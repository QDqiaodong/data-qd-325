"""Authenticate and persist webhook events from configured senders.

In addition to signature verification and durable deduplication, ``Inbox``
tracks a byte budget over *pending* events, supports bounded prefix claims
with durable leases and atomic prefix acknowledgement.  All operations are
safe for concurrent processes sharing one SQLite database.
"""
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from bisect import bisect_right
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler
from itertools import product


IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,64}')
TIMESTAMP = re.compile(r'[0-9]{1,12}')
SIGNATURE = re.compile(r'[0-9a-f]{64}')
MAX_BODY = 65536

CAPACITY_MAX = 2 ** 31 - 1
BUDGET_MAX = 1_048_576
TTL_MAX = 300
NOW_MAX = 2 ** 63 - 301
MAX_SENDERS = 6
MAX_PREFIX = 16

_CREATE_EVENTS = (
    'CREATE TABLE IF NOT EXISTS events ('
    'sender TEXT, event TEXT, body BLOB, '
    'PRIMARY KEY(sender,event))'
)
_CREATE_META = 'CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)'
_CREATE_CLAIMS = (
    'CREATE TABLE IF NOT EXISTS claims ('
    'token TEXT PRIMARY KEY, issued_at INTEGER NOT NULL, ttl INTEGER NOT NULL, '
    "status TEXT NOT NULL CHECK(status IN ('active','ended')))"
)
_CREATE_CLAIM_ITEMS = (
    'CREATE TABLE IF NOT EXISTS claim_items ('
    'token TEXT NOT NULL, sender TEXT NOT NULL, pos INTEGER NOT NULL, '
    'event TEXT NOT NULL, charge INTEGER NOT NULL, '
    'PRIMARY KEY(token, sender, pos))'
)


def signature(key, sender, event, timestamp, body):
    prefix = f'webhook-inbox-v1\n{sender}\n{event}\n{timestamp}\n'.encode('ascii')
    return hmac.new(key, prefix + body, hashlib.sha256).hexdigest()


def _strict_int(value, low, high, name):
    # ``type is int`` deliberately rejects bool (bool is a subclass of int).
    if type(value) is not int or not (low <= value <= high):
        raise ValueError(f'{name} must be an integer in [{low}, {high}]')
    return value


def _charge(body):
    return max(1, len(body))


def _solve_prefixes(per_sender, budget):
    """Choose one prefix length per sender.

    ``per_sender[i]`` is ``(prefix_costs, items)`` where ``prefix_costs[k]``
    is the total charge of the first ``k`` events.  Maximise the total charge
    not exceeding ``budget``; ties are resolved by the lexicographically
    largest tuple of prefix lengths in sender argument order.

    With at most six senders and sixteen prefix choices each, a meet-in-the-
    middle enumeration (at most 17**3 entries per half) is exact and cheap.
    Returns ``(lengths_tuple, total_charge)``.
    """
    n = len(per_sender)
    split = (n + 1) // 2
    halves = (per_sender[:split], per_sender[split:])

    def enumerate_half(half):
        choice_lists = [costs for costs, _items in half]
        if not choice_lists:
            return ((0, ()),)
        entries = []
        ranges = [range(len(costs)) for costs in choice_lists]
        for lengths in product(*ranges):
            total = sum(choice_lists[j][lengths[j]] for j in range(len(choice_lists)))
            entries.append((total, lengths))
        return entries

    left_entries = enumerate_half(halves[0])
    right_entries = enumerate_half(halves[1])

    # For each exact right-hand cost keep the lexicographically largest
    # length vector; then answer "largest cost <= limit" by binary search.
    best_right_by_cost = {}
    for cost, lengths in right_entries:
        current = best_right_by_cost.get(cost)
        if current is None or lengths > current:
            best_right_by_cost[cost] = lengths
    right_costs = sorted(best_right_by_cost)
    right_vectors = [best_right_by_cost[cost] for cost in right_costs]

    best_total = -1
    best_lengths = None
    for left_cost, left_lengths in left_entries:
        if left_cost > budget:
            continue
        index = bisect_right(right_costs, budget - left_cost) - 1
        right_cost = right_costs[index]
        candidate_total = left_cost + right_cost
        candidate_lengths = left_lengths + right_vectors[index]
        if (best_lengths is None or candidate_total > best_total
                or (candidate_total == best_total and candidate_lengths > best_lengths)):
            best_total = candidate_total
            best_lengths = candidate_lengths
    return best_lengths, best_total


class Inbox:
    def __init__(self, path, *, capacity=None):
        if capacity is not None:
            _strict_int(capacity, 1, CAPACITY_MAX, 'capacity')
        self.path = path
        # Capacity is immutable for a database once explicitly set; ``None``
        # means the library was opened without a pending-byte limit.
        self._capacity = None

        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            conn.execute('PRAGMA busy_timeout=10000')
            conn.execute('BEGIN IMMEDIATE')
            conn.execute(_CREATE_EVENTS)
            columns = [row[1] for row in conn.execute('PRAGMA table_info(events)')]
            if 'state' not in columns:
                # Existing rows (including every event from a baseline-era
                # database) become pending when the new capability is enabled.
                conn.execute(
                    "ALTER TABLE events ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'")
            conn.execute(_CREATE_META)
            conn.execute(_CREATE_CLAIMS)
            conn.execute(_CREATE_CLAIM_ITEMS)

            stored_row = conn.execute("SELECT value FROM meta WHERE key='capacity'").fetchone()
            stored_capacity = stored_row[0] if stored_row is not None else None
            if capacity is not None:
                if stored_capacity is not None and stored_capacity != capacity:
                    raise ValueError(
                        f'capacity was already set to {stored_capacity}; '
                        f'cannot change it to {capacity}')
                if stored_capacity is None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('capacity', ?)", (capacity,))
                self._capacity = capacity
            else:
                self._capacity = stored_capacity
            conn.execute('COMMIT')
        except BaseException:
            try:
                conn.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def _transaction(self):
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            conn.execute('PRAGMA busy_timeout=10000')
            conn.execute('BEGIN IMMEDIATE')
            yield conn
            conn.execute('COMMIT')
        except BaseException:
            try:
                conn.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def accept(self, sender, event, body):
        """Persist a verified event.

        Returns the HTTP-style status: 201 for a new accepted event, 200 for
        a byte-identical retry, 409 for a conflicting retry and 503 when the
        pending-byte budget would be exceeded.  Duplicate identities are
        arbitrated before the capacity check, so retries keep their semantics
        even after acknowledgement or when the inbox is full.
        """
        charge = _charge(body)
        with self._transaction() as db:
            existing = db.execute(
                'SELECT body FROM events WHERE sender=? AND event=?', (sender, event)
            ).fetchone()
            if existing is not None:
                result = 200 if existing[0] == body else 409
            elif self._capacity is not None:
                used = db.execute(
                    "SELECT COALESCE(SUM(max(1, length(body))), 0) "
                    "FROM events WHERE state='pending'"
                ).fetchone()[0]
                if used + charge > self._capacity:
                    result = 503
                else:
                    db.execute(
                        'INSERT INTO events(sender, event, body, state) '
                        "VALUES (?, ?, ?, 'pending')",
                        (sender, event, body))
                    result = 201
            else:
                db.execute(
                    'INSERT INTO events(sender, event, body, state) '
                    "VALUES (?, ?, ?, 'pending')",
                    (sender, event, body))
                result = 201
        return result

    def events(self):
        """Return every event ever accepted, including acknowledged ones."""
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            return tuple(db.execute(
                'SELECT sender, event, body FROM events ORDER BY sender, event'))

    def claim(self, senders, budget, *, now, ttl=30):
        """Claim a budget-maximising prefix of at most 16 pending events per sender.

        Returns ``(token, rows)`` where ``rows`` is a tuple of
        ``(sender, event, body)`` in sender argument order and receipt
        (SQLite ``rowid``) order, or ``None`` when no event can be taken.
        """
        if type(senders) is not tuple or not (1 <= len(senders) <= MAX_SENDERS):
            raise ValueError('senders must be a tuple of 1 to 6 sender identifiers')
        seen = set()
        for sender in senders:
            if type(sender) is not str or not sender:
                raise ValueError('each sender identifier must be a non-empty string')
            if sender in seen:
                raise ValueError('senders must be distinct')
            seen.add(sender)
        _strict_int(budget, 1, BUDGET_MAX, 'budget')
        _strict_int(now, 0, NOW_MAX, 'now')
        _strict_int(ttl, 1, TTL_MAX, 'ttl')

        with self._transaction() as db:
            # Senders carrying a still-valid lease are excluded wholesale,
            # including the unclaimed suffix of their earliest events.
            occupied = {
                row[0] for row in db.execute(
                    'SELECT DISTINCT i.sender FROM claims AS c '
                    'JOIN claim_items AS i ON i.token = c.token '
                    "WHERE c.status = 'active' AND ? < c.issued_at + c.ttl",
                    (now,))
            }

            per_sender = []
            for sender in senders:
                if sender in occupied:
                    per_sender.append(([0], ()))
                    continue
                fetched = db.execute(
                    'SELECT event, body FROM events '
                    "WHERE sender = ? AND state = 'pending' "
                    'ORDER BY rowid ASC LIMIT ?',
                    (sender, MAX_PREFIX)).fetchall()
                items = tuple(
                    (event, body, _charge(body)) for event, body in fetched)
                costs = [0]
                for _event, _body, charge in items:
                    costs.append(costs[-1] + charge)
                per_sender.append((costs, items))

            lengths, total = _solve_prefixes(per_sender, budget)
            if total == 0:
                result = None
            else:
                token = 'clm-' + secrets.token_hex(16)
                item_rows = []
                rows = []
                for index, sender in enumerate(senders):
                    take = lengths[index]
                    if take == 0:
                        continue
                    items = per_sender[index][1]
                    for pos in range(take):
                        event, body, charge = items[pos]
                        item_rows.append((token, sender, pos, event, charge))
                        rows.append((sender, event, body))
                db.execute(
                    'INSERT INTO claims(token, issued_at, ttl, status) '
                    "VALUES (?, ?, ?, 'active')",
                    (token, now, ttl))
                db.executemany(
                    'INSERT INTO claim_items(token, sender, pos, event, charge) '
                    'VALUES (?, ?, ?, ?, ?)', item_rows)
                result = (token, tuple(rows))
        return result

    def ack(self, token, counts, *, now):
        """Commit the successful prefixes of a claim and end its lease.

        Returns ``'committed'`` or ``'stale'`` (unknown, ended or expired
        token).  Invalid arguments or batch-inconsistent counts raise
        ``ValueError`` without changing anything.
        """
        if type(token) is not str:
            raise ValueError('token must be a string')
        if type(counts) is not dict:
            raise ValueError('counts must be a dict mapping sender to prefix length')
        _strict_int(now, 0, NOW_MAX, 'now')
        for sender, length in counts.items():
            if type(sender) is not str or not sender:
                raise ValueError('counts keys must be non-empty sender strings')
            # Type and sign are argument validity; the range relative to the
            # granted prefix is checked only for a live batch below.
            if type(length) is not int or length < 0:
                raise ValueError('counts lengths must be non-negative integers')

        with self._transaction() as db:
            claim_row = db.execute(
                "SELECT status, issued_at, ttl FROM claims WHERE token = ?",
                (token,)).fetchone()
            if claim_row is None:
                result = 'stale'
            else:
                status, issued_at, ttl = claim_row
                if status == 'ended' or now >= issued_at + ttl:
                    result = 'stale'
                else:
                    granted = dict(db.execute(
                        'SELECT sender, COUNT(*) FROM claim_items WHERE token = ? '
                        'GROUP BY sender', (token,)).fetchall())
                    # Validate the whole mapping before any mutation.
                    for sender, length in counts.items():
                        if sender not in granted or length > granted[sender]:
                            raise ValueError(
                                'counts contain a sender or prefix length '
                                'not covered by this claim')
                    for sender, length in counts.items():
                        if length > 0:
                            db.execute(
                                "UPDATE events SET state = 'committed' "
                                'WHERE sender = ? AND event IN ('
                                'SELECT event FROM claim_items '
                                'WHERE token = ? AND sender = ? AND pos < ?)',
                                (sender, token, sender, length))
                    db.execute(
                        "UPDATE claims SET status = 'ended' WHERE token = ?", (token,))
                    result = 'committed'
        return result


def handler(inbox, senders, *, clock=time.time, tolerance=60):
    senders = dict(senders)
    if (type(tolerance) is not int or tolerance < 0
            or any(not isinstance(key, bytes) or len(key) < 32 for key in senders.values())):
        raise ValueError('expected nonnegative tolerance and keys of at least 32 bytes')

    class Ingress(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def reply(self, status):
            self.send_response(status)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def header(self, name):
            values = self.headers.get_all(name, [])
            return values[0] if len(values) == 1 else ''

        def do_POST(self):
            if self.path != '/webhooks':
                self.reply(404)
                return
            sender, event = self.header('X-Sender'), self.header('X-Event')
            stamp, signed = self.header('X-Time'), self.header('X-Signature')
            size = self.header('Content-Length')
            if (not IDENTIFIER.fullmatch(sender) or not IDENTIFIER.fullmatch(event)
                    or not TIMESTAMP.fullmatch(stamp) or not TIMESTAMP.fullmatch(size)
                    or 'Transfer-Encoding' in self.headers):
                self.reply(400)
                return
            key = senders.get(sender)
            if key is None or not SIGNATURE.fullmatch(signed) or abs(int(clock()) - int(stamp)) > tolerance:
                self.reply(401)
                return
            size = int(size)
            if size > MAX_BODY:
                self.reply(413)
                return
            body = self.rfile.read(size)
            if len(body) != size:
                self.reply(400)
                return
            if not hmac.compare_digest(signature(key, sender, event, stamp, body), signed):
                self.reply(401)
                return
            self.reply(inbox.accept(sender, event, body))

        def log_message(self, fmt, *args):
            pass

    return Ingress
