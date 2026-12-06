"""Authenticate and persist webhook events from configured senders.

In addition to signature verification and durable deduplication, ``Inbox``
tracks a byte budget over *pending* events, supports bounded prefix claims
with durable leases and atomic prefix acknowledgement, and can export/merge
JSON Lines disaster-recovery archives while both sides keep accepting events.
All operations are safe for concurrent processes sharing one SQLite database.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
import zlib
from bisect import bisect_right
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler
from itertools import product


IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,64}')
TIMESTAMP = re.compile(r'[0-9]{1,12}')
SIGNATURE = re.compile(r'[0-9a-f]{64}')
MAX_BODY = 65536

ARCHIVE_EVENTS_MAX = 4096
ARCHIVE_LINE_MAX = 90 * 1024
_SCRATCH_READ = 65536

CAPACITY_MAX = 2 ** 31 - 1
BUDGET_MAX = 1_048_576
TTL_MAX = 300
NOW_MAX = 2 ** 63 - 301
MAX_SENDERS = 6
MAX_PREFIX = 16

# Subscriber fanout limits from the routing contract.
MAX_ACTIVE_SUBSCRIBERS = 512
MAX_CUMULATIVE_PAIRS = 2048
MAX_GENERATION = 2 ** 31 - 1
MAX_SELECTORS_PER_ROUTE = 4
MAX_DELIVERY_ROWS = 32
# Assignments packed into one raw LEB128-delta tail chunk before it is
# compressed and sealed.  The active tail stays small so appends are cheap
# read-modify-write updates while sealed streams remain highly compressible.
DELIVERY_CHUNK_CAP = 128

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

# --- Subscriber fanout -----------------------------------------------------
# Every (subscriber, generation) pair ever installed is kept forever; the
# count of these rows is the cumulative 2048-pair limit.  ``routes`` is the
# atomically replaced active table (one row per active subscriber).
_CREATE_ROUTE_PAIRS = (
    'CREATE TABLE IF NOT EXISTS route_pairs ('
    'id INTEGER PRIMARY KEY, '
    'subscriber TEXT NOT NULL, generation INTEGER NOT NULL, '
    'UNIQUE(subscriber, generation))'
)
_CREATE_ROUTES = (
    'CREATE TABLE IF NOT EXISTS routes ('
    'subscriber TEXT PRIMARY KEY, generation INTEGER NOT NULL, '
    'selectors TEXT NOT NULL)'
)
# Per-pair assignment stream: sealed, zlib-compressed LEB128 delta chunks
# plus one small mutable raw tail chunk.  Values are events.rowid references
# in receipt (fanout) order; appends never move or rewrite sealed history.
_CREATE_DELIVERY_TAIL = (
    'CREATE TABLE IF NOT EXISTS dl_tail ('
    'pair_id INTEGER PRIMARY KEY, chunk_no INTEGER NOT NULL, '
    'cnt INTEGER NOT NULL, last_rowid INTEGER NOT NULL DEFAULT 0, '
    'data BLOB NOT NULL)'
)
_CREATE_DELIVERY_CHUNKS = (
    'CREATE TABLE IF NOT EXISTS dl_chunks ('
    'pair_id INTEGER NOT NULL, chunk_no INTEGER NOT NULL, '
    'data BLOB NOT NULL, '
    'PRIMARY KEY(pair_id, chunk_no)) WITHOUT ROWID'
)
# Bit i set means sequence position i of the pair's stream was confirmed.
_CREATE_DELIVERY_BITMAPS = (
    'CREATE TABLE IF NOT EXISTS dl_bitmaps ('
    'pair_id INTEGER PRIMARY KEY, bits BLOB NOT NULL)'
)
# At most one 'open' batch per pair (partial unique index below).  ``positions``
# packs the stream positions (LEB128) in returned-row order.
_CREATE_DELIVERY_BATCHES = (
    'CREATE TABLE IF NOT EXISTS dl_batches ('
    'token TEXT PRIMARY KEY, pair_id INTEGER NOT NULL, '
    "status TEXT NOT NULL CHECK(status IN ('open','ended')), "
    'positions BLOB NOT NULL)'
)
_CREATE_DELIVERY_BATCH_OPEN_INDEX = (
    'CREATE UNIQUE INDEX IF NOT EXISTS dl_batches_open_pair '
    "ON dl_batches(pair_id) WHERE status = 'open'"
)


def signature(key, sender, event, timestamp, body):
    prefix = f'webhook-inbox-v1\n{sender}\n{event}\n{timestamp}\n'.encode('ascii')
    return hmac.new(key, prefix + body, hashlib.sha256).hexdigest()


def _strict_int(value, low, high, name):
    # ``type is int`` deliberately rejects bool (bool is a subclass of int).
    if type(value) is not int or not (low <= value <= high):
        raise ValueError(f'{name} must be an integer in [{low}, {high}]')
    return value


def _check_identifier(value, name):
    if type(value) is not str or IDENTIFIER.fullmatch(value) is None:
        raise ValueError(
            f'{name} must be a non-empty string of 1 to 64 characters '
            'from [A-Za-z0-9_-]')
    return value


def _leb_encode(value):
    """Encode a non-negative integer as unsigned LEB128."""
    if type(value) is not int or value < 0:
        raise ValueError('LEB128 value must be a non-negative integer')
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _leb_encode_many(values):
    return b''.join(_leb_encode(value) for value in values)


def _leb_decode_all(data):
    """Decode a concatenated run of unsigned LEB128 integers."""
    values = []
    accumulator = 0
    shift = 0
    for byte in data:
        accumulator |= (byte & 0x7F) << shift
        if byte & 0x80:
            shift += 7
            if shift > 63:
                raise ValueError('invalid LEB128 stream')
        else:
            values.append(accumulator)
            accumulator = 0
            shift = 0
    if shift:
        raise ValueError('truncated LEB128 stream')
    return values


def _extend_leb_chunk(out, raw):
    """Append absolute event rowids from one self-contained delta chunk.

    The first LEB128 value is the chunk's first absolute rowid; every later
    value is the positive gap to the preceding rowid.
    """
    values = _leb_decode_all(raw)
    absolute = 0
    for index, value in enumerate(values):
        absolute = value if index == 0 else absolute + value
        out.append(absolute)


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
            conn.execute(_CREATE_ROUTE_PAIRS)
            conn.execute(_CREATE_ROUTES)
            conn.execute(_CREATE_DELIVERY_TAIL)
            conn.execute(_CREATE_DELIVERY_CHUNKS)
            conn.execute(_CREATE_DELIVERY_BITMAPS)
            conn.execute(_CREATE_DELIVERY_BATCHES)
            conn.execute(_CREATE_DELIVERY_BATCH_OPEN_INDEX)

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
                    cur = db.execute(
                        'INSERT INTO events(sender, event, body, state) '
                        "VALUES (?, ?, ?, 'pending')",
                        (sender, event, body))
                    # Fanout shares this exact transaction/commit point: the
                    # active route table read here decides every recipient.
                    self._fanout_event(db, sender, event, cur.lastrowid)
                    result = 201
            else:
                cur = db.execute(
                    'INSERT INTO events(sender, event, body, state) '
                    "VALUES (?, ?, ?, 'pending')",
                    (sender, event, body))
                self._fanout_event(db, sender, event, cur.lastrowid)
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

    # ------------------------------------------------------------------
    # Subscriber fanout and per-generation delivery batches
    # ------------------------------------------------------------------
    def replace_routes(self, routes):
        """Atomically replace the entire active routing table.

        ``routes`` maps each subscriber name to ``(generation, selectors)``
        where ``selectors`` is a tuple of 1..4 ``(sender, prefix)`` rules.
        Senders match exactly; ``prefix`` (empty means every event) matches
        the event id by prefix.  A subscription matches an event at most once
        even when several rules overlap.  At most 512 active subscribers and
        2048 cumulative ``(subscriber, generation)`` pairs per database are
        allowed.  Any validation failure raises ``ValueError`` and leaves the
        previous table (and all progress) in effect.  Re-activating a known
        ``(subscriber, generation)`` pair continues its stored progress.
        """
        if type(routes) is not dict:
            raise ValueError('routes must be a dict of subscriber -> (generation, selectors)')
        if len(routes) > MAX_ACTIVE_SUBSCRIBERS:
            raise ValueError(
                f'at most {MAX_ACTIVE_SUBSCRIBERS} active subscribers are supported')

        normalized = []
        for subscriber, route in routes.items():
            _check_identifier(subscriber, 'subscriber')
            if type(route) is not tuple or len(route) != 2:
                raise ValueError('each route must be a (generation, selectors) tuple')
            generation, selectors = route
            _strict_int(generation, 1, MAX_GENERATION, 'generation')
            if (type(selectors) is not tuple
                    or not (1 <= len(selectors) <= MAX_SELECTORS_PER_ROUTE)):
                raise ValueError(
                    'selectors must be a tuple of 1 to 4 (sender, prefix) rules')
            rules = []
            for rule in selectors:
                if type(rule) is not tuple or len(rule) != 2:
                    raise ValueError('each selector must be a (sender, prefix) tuple')
                sender, prefix = rule
                _check_identifier(sender, 'selector sender')
                if (type(prefix) is not str
                        or (prefix != '' and IDENTIFIER.fullmatch(prefix) is None)):
                    raise ValueError('selector prefix must be empty or an event identifier')
                rules.append((sender, prefix))
            normalized.append((subscriber, generation, rules))

        with self._transaction() as db:
            for subscriber, generation, _rules in normalized:
                db.execute(
                    'INSERT OR IGNORE INTO route_pairs(subscriber, generation) '
                    'VALUES (?, ?)', (subscriber, generation))
            pair_count = db.execute('SELECT COUNT(*) FROM route_pairs').fetchone()[0]
            if pair_count > MAX_CUMULATIVE_PAIRS:
                raise ValueError(
                    f'at most {MAX_CUMULATIVE_PAIRS} (subscriber, generation) '
                    'pairs may be recorded per database')
            # Every known pair gets a tail row; an existing tail (and its
            # un-sealed assignments) is preserved on re-activation.
            db.execute(
                'INSERT OR IGNORE INTO dl_tail('
                'pair_id, chunk_no, cnt, last_rowid, data) '
                'SELECT id, 0, 0, 0, ? FROM route_pairs', (b'',))
            db.execute('DELETE FROM routes')
            for subscriber, generation, rules in normalized:
                db.execute(
                    'INSERT INTO routes(subscriber, generation, selectors) '
                    'VALUES (?, ?, ?)',
                    (subscriber, generation,
                     json.dumps(rules, separators=(',', ':'), ensure_ascii=False)))

    def pull_delivery(self, subscriber, generation):
        """Return the open batch for ``(subscriber, generation)`` or ``None``.

        The batch is a ``(ticket, rows)`` pair with at most 32
        ``(sender, event, body)`` rows in receipt order.  While a batch is
        open every pull (same process, another process, or after reopening)
        returns the identical ticket and rows.  A new batch is formed only
        after the previous one has been ended by ``finish_delivery``.
        """
        _check_identifier(subscriber, 'subscriber')
        _strict_int(generation, 1, MAX_GENERATION, 'generation')

        with self._transaction() as db:
            pair = db.execute(
                'SELECT id FROM route_pairs WHERE subscriber = ? AND generation = ?',
                (subscriber, generation)).fetchone()
            if pair is None:
                return None
            pair_id = pair[0]
            sequence = self._delivery_sequence(db, pair_id)

            batch = db.execute(
                "SELECT token, positions FROM dl_batches "
                "WHERE pair_id = ? AND status = 'open'", (pair_id,)).fetchone()
            if batch is not None:
                token, packed_positions = batch
                positions = _leb_decode_all(bytes(packed_positions))
            else:
                bitmap = self._confirmed_bitmap(db, pair_id)
                positions = []
                for pos in range(len(sequence)):
                    byte_index = pos >> 3
                    if (byte_index >= len(bitmap)
                            or not (bitmap[byte_index] & (1 << (pos & 7)))):
                        positions.append(pos)
                        if len(positions) == MAX_DELIVERY_ROWS:
                            break
                if not positions:
                    return None
                token = 'dlv-' + secrets.token_hex(16)
                db.execute(
                    "INSERT INTO dl_batches(token, pair_id, status, positions) "
                    "VALUES (?, ?, 'open', ?)",
                    (token, pair_id, _leb_encode_many(positions)))

            rows = []
            for pos in positions:
                event_row = db.execute(
                    'SELECT sender, event, body FROM events WHERE rowid = ?',
                    (sequence[pos],)).fetchone()
                if event_row is None:
                    raise RuntimeError('delivery references an event that no longer exists')
                rows.append(event_row)
            return token, tuple(rows)

    def finish_delivery(self, subscriber, generation, ticket, done):
        """Confirm selected indices of the open delivery batch and end it.

        ``done`` is a tuple of distinct non-negative integer indices into the
        rows returned by ``pull_delivery``.  Only those entries are marked
        confirmed; every other batch entry and all later assignments form the
        next batch in receipt order.  Returns ``'committed'``, or ``'stale'``
        for an unknown, ended or generation-mismatched ticket (without
        changing state).  Malformed arguments or an index outside the valid
        batch range raise ``ValueError`` atomically.
        """
        _check_identifier(subscriber, 'subscriber')
        _strict_int(generation, 1, MAX_GENERATION, 'generation')
        if type(ticket) is not str:
            raise ValueError('ticket must be a string')
        if type(done) is not tuple:
            raise ValueError('done must be a tuple of distinct non-negative indices')
        indices = []
        seen = set()
        for index in done:
            # ``type is int`` rejects bool even though bool subclasses int.
            if type(index) is not int or index < 0:
                raise ValueError('done indices must be non-negative integers')
            if index in seen:
                raise ValueError('done indices must be distinct')
            seen.add(index)
            indices.append(index)

        with self._transaction() as db:
            batch = db.execute(
                'SELECT b.pair_id, b.status, b.positions, '
                'p.subscriber, p.generation '
                'FROM dl_batches AS b JOIN route_pairs AS p ON p.id = b.pair_id '
                'WHERE b.token = ?', (ticket,)).fetchone()
            if batch is None:
                return 'stale'
            pair_id, status, packed_positions, batch_subscriber, batch_generation = batch
            if (batch_subscriber != subscriber or batch_generation != generation
                    or status != 'open'):
                return 'stale'

            positions = _leb_decode_all(bytes(packed_positions))
            for index in indices:
                if index >= len(positions):
                    raise ValueError('done index is outside the valid batch range')

            self._mark_confirmed(
                db, pair_id, [positions[index] for index in indices])
            db.execute(
                "UPDATE dl_batches SET status = 'ended' WHERE token = ?", (ticket,))
            return 'committed'

    def _fanout_event(self, db, sender, event, rowid):
        """Assign one newly inserted event to all routes active in ``db``.

        The caller's transaction owns the event insert; reading ``routes``
        here and inserting the assignments in the same transaction gives the
        single commit point required by the contract.  Each active
        subscriber appears once, so overlapping selectors never duplicate a
        delivery.
        """
        route_rows = db.execute(
            'SELECT r.selectors, p.id '
            'FROM routes AS r JOIN route_pairs AS p '
            'ON p.subscriber = r.subscriber AND p.generation = r.generation'
        ).fetchall()
        for encoded_selectors, pair_id in route_rows:
            try:
                rules = json.loads(encoded_selectors)
            except (ValueError, TypeError):
                raise ValueError('stored route selectors are invalid') from None
            for rule_sender, prefix in rules:
                if rule_sender == sender and event.startswith(prefix):
                    self._append_delivery(db, pair_id, rowid)
                    break

    def _append_delivery(self, db, pair_id, rowid):
        """Append one event rowid to a pair's compact assignment stream."""
        row = db.execute(
            'SELECT chunk_no, cnt, data, last_rowid FROM dl_tail '
            'WHERE pair_id = ?', (pair_id,)).fetchone()
        if row is None:
            # Defensive path; replace_routes normally provisions the tail.
            db.execute(
                'INSERT INTO dl_tail(pair_id, chunk_no, cnt, last_rowid, data) '
                'VALUES (?, 0, 0, 0, ?)', (pair_id, b''))
            chunk_no, cnt, data, last_rowid = 0, 0, b'', 0
        else:
            chunk_no, cnt, data, last_rowid = row
        data = bytes(data) + _leb_encode(rowid - last_rowid)
        cnt += 1
        if cnt >= DELIVERY_CHUNK_CAP:
            db.execute(
                'INSERT INTO dl_chunks(pair_id, chunk_no, data) VALUES (?, ?, ?)',
                (pair_id, chunk_no, zlib.compress(data, 6)))
            db.execute(
                'UPDATE dl_tail SET chunk_no = ?, cnt = 0, last_rowid = 0, data = ? '
                'WHERE pair_id = ?', (chunk_no + 1, b'', pair_id))
        else:
            db.execute(
                'UPDATE dl_tail SET cnt = ?, last_rowid = ?, data = ? '
                'WHERE pair_id = ?', (cnt, rowid, data, pair_id))

    def _delivery_sequence(self, db, pair_id):
        """Decode a pair's assignment stream into event rowids in order."""
        rowids = []
        chunks = db.execute(
            'SELECT data FROM dl_chunks WHERE pair_id = ? ORDER BY chunk_no',
            (pair_id,)).fetchall()
        for (data,) in chunks:
            _extend_leb_chunk(rowids, zlib.decompress(bytes(data)))
        tail = db.execute(
            'SELECT data FROM dl_tail WHERE pair_id = ?', (pair_id,)).fetchone()
        if tail is not None and tail[0]:
            _extend_leb_chunk(rowids, bytes(tail[0]))
        return rowids

    def _confirmed_bitmap(self, db, pair_id):
        row = db.execute(
            'SELECT bits FROM dl_bitmaps WHERE pair_id = ?', (pair_id,)).fetchone()
        return bytearray(row[0]) if row is not None else bytearray()

    def _mark_confirmed(self, db, pair_id, positions):
        if not positions:
            return
        bits = self._confirmed_bitmap(db, pair_id)
        needed = max(positions) // 8 + 1
        if len(bits) < needed:
            bits.extend(b'\x00' * (needed - len(bits)))
        for position in positions:
            bits[position >> 3] |= 1 << (position & 7)
        blob = bytes(bits)
        exists = db.execute(
            'SELECT 1 FROM dl_bitmaps WHERE pair_id = ?', (pair_id,)).fetchone()
        if exists is None:
            db.execute(
                'INSERT INTO dl_bitmaps(pair_id, bits) VALUES (?, ?)',
                (pair_id, blob))
        else:
            db.execute(
                'UPDATE dl_bitmaps SET bits = ? WHERE pair_id = ?', (blob, pair_id))

    def write_archive(self, sink, *, scratch_dir):
        """Export every event to ``sink`` as a JSON Lines archive.

        The cut point is taken before the first byte reaches ``sink``.  A
        short read-only transaction freezes the selected ``(sender, event)``
        identities and their states; event bodies are fetched afterwards in
        short autocommit statements (bodies are immutable), so a stalled sink
        never keeps a lock that would block another process from accepting
        events or acknowledging a claim.  Events committed after the cut
        never appear, and acknowledgements after the cut cannot alter the
        exported states.

        Bodies are streamed one at a time, so the caller may hold an arbitrarily
        large (and incompressible) archive stream within a small address space.
        No temporary copies are kept under ``scratch_dir`` (it is only created
        if absent); more than 4096 events raise ``ValueError`` before any output
        is written.  Write errors propagate to the caller, who discards the
        partial sink.  Returns the number of exported events.
        """
        os.makedirs(scratch_dir, exist_ok=True)

        with closing(sqlite3.connect(self.path, timeout=10,
                                     isolation_level=None)) as db:
            try:
                db.execute('PRAGMA busy_timeout=10000')
                db.execute('BEGIN')
                total = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
                if total > ARCHIVE_EVENTS_MAX:
                    raise ValueError(
                        f'cannot archive {total} events; the limit is '
                        f'{ARCHIVE_EVENTS_MAX}')
                rows = db.execute(
                    "SELECT rowid, sender, event, state, length(body) FROM events "
                    'ORDER BY rowid').fetchall()
                db.execute('COMMIT')
            except BaseException:
                try:
                    db.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
                raise

            for _rowid, sender, event, state, size in rows:
                if not IDENTIFIER.fullmatch(sender) or not IDENTIFIER.fullmatch(event):
                    raise ValueError('source contains an invalid event identity')
                if state not in ('pending', 'committed'):
                    raise ValueError('source contains an invalid event state')
                if size > MAX_BODY:
                    raise ValueError('source contains a body above the HTTP limit')

            _write_all(sink, b'["webhook-inbox",1]\n')
            digest = hashlib.sha256()
            exported = 0

            for _rowid, sender, event, state, _size in rows:
                body = _read_body(db, sender, event)
                line = _encode_event_line(sender, event, body, state)
                del body
                if len(line) > ARCHIVE_LINE_MAX:
                    raise ValueError('an event line would exceed the archive limit')
                _write_all(sink, line)
                digest.update(line)
                exported += 1

            _write_all(sink,
                json.dumps(['end', exported, digest.hexdigest()],
                           separators=(',', ':')).encode('utf-8') + b'\n')
            return exported

    def restore_archive(self, source, *, now):
        """Merge a JSON Lines archive from ``source`` into this inbox.

        The whole stream is validated into local temporary storage first, so
        a stalled source never blocks the target from accepting events.  The
        merge is then decided against the target's state at that moment and
        applied in one transaction.

        Returns ``'restored'``, ``'conflict'``, ``'busy'`` or ``'capacity'``.
        Truncation, digest/count mismatch, malformed lines, oversized lines,
        duplicate identities inside the archive and limit violations raise
        ``ValueError`` before the target database is touched; I/O errors
        propagate.  Differing bodies for an existing identity reject the
        archive as ``conflict``; changing a pending event covered by a still
        valid claim would reject as ``busy``; a merge that pushes pending
        charge above the target capacity and increases it rejects as
        ``capacity``.  Rejections leave events, states and quota untouched.
        Archive-only events are appended in archive order.
        """
        _strict_int(now, 0, NOW_MAX, 'now')

        with tempfile.TemporaryFile(prefix='webhook-restore-') as spool:
            records = _parse_archive(source, spool)
            with self._transaction() as db:
                capacity_row = db.execute(
                    "SELECT value FROM meta WHERE key='capacity'").fetchone()
                capacity = capacity_row[0] if capacity_row is not None else None
                used = db.execute(
                    "SELECT COALESCE(SUM(max(1, length(body))), 0) "
                    "FROM events WHERE state='pending'").fetchone()[0]

                actions = []
                pending_total = used
                busy = False
                for sender, event, state, offset, length in records:
                    body = _read_spool(spool, offset, length)
                    row = db.execute(
                        'SELECT body, state FROM events '
                        'WHERE sender = ? AND event = ?',
                        (sender, event)).fetchone()
                    if row is None:
                        actions.append(('insert', sender, event, state, offset, length))
                        if state == 'pending':
                            pending_total += _charge(body)
                        continue

                    old_body, old_state = row
                    if old_body != body:
                        return 'conflict'
                    if state == 'committed' and old_state == 'pending':
                        pending_total -= _charge(old_body)
                        if _claimed(db, sender, event, now):
                            busy = True
                        actions.append(('commit', sender, event))
                    # Any other combination keeps the target's current
                    # state: committed stays committed either way, and
                    # pending plus pending stays pending.

                if busy:
                    return 'busy'
                if (capacity is not None and pending_total > capacity
                        and pending_total > used):
                    return 'capacity'

                for action in actions:
                    if action[0] == 'insert':
                        _, sender, event, state, offset, length = action
                        body = _read_spool(spool, offset, length)
                        db.execute(
                            'INSERT INTO events(sender, event, body, state) '
                            'VALUES (?, ?, ?, ?)',
                            (sender, event, body, state))
                    else:
                        _, sender, event = action
                        db.execute(
                            "UPDATE events SET state = 'committed' "
                            'WHERE sender = ? AND event = ?', (sender, event))
            return 'restored'


def _iter_lines(stream, limit):
    """Yield newline-terminated lines (without ``\\n``) from a binary stream.

    A line longer than ``limit`` or an unterminated final line raises
    ``ValueError``; read errors from ``stream`` propagate unchanged.
    """
    buffered = b''
    eof = False
    while True:
        while b'\n' not in buffered and not eof:
            chunk = stream.read(_SCRATCH_READ)
            if not chunk:
                eof = True
            else:
                buffered += chunk
                if b'\n' not in buffered and len(buffered) > limit:
                    raise ValueError('archive line exceeds the size limit')
        if b'\n' not in buffered:
            if buffered:
                raise ValueError('archive is truncated (unterminated final line)')
            return
        line, buffered = buffered.split(b'\n', 1)
        if len(line) > limit:
            raise ValueError('archive line exceeds the size limit')
        yield line


def _json_value(line):
    try:
        value = json.loads(line.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValueError('archive line is not valid UTF-8 JSON') from None
    return value


def _decode_base64(text):
    if type(text) is not str:
        raise ValueError('archive body must be a base64 string')
    try:
        body = base64.b64decode(text.encode('ascii'), validate=True)
    except (UnicodeEncodeError, ValueError):
        raise ValueError('archive body is not valid base64') from None
    if base64.b64encode(body).decode('ascii') != text:
        raise ValueError('archive body is not canonical base64')
    if len(body) > MAX_BODY:
        raise ValueError('archive body exceeds the HTTP body limit')
    return body


def _parse_archive(source, spool):
    """Validate an archive stream and spool its bodies to ``spool``.

    Returns records ``(sender, event, state, offset, length)`` in archive
    order.  The digest covers the raw bytes of every event line including
    its newline.
    """
    lines = _iter_lines(source, ARCHIVE_LINE_MAX)
    try:
        header_line = next(lines)
    except StopIteration:
        raise ValueError('archive is empty') from None
    header = _json_value(header_line)
    if (type(header) is not list or len(header) != 2
            or header[0] != 'webhook-inbox' or type(header[1]) is not int
            or header[1] != 1):
        raise ValueError('archive header is invalid')

    digest = hashlib.sha256()
    records = []
    seen = set()
    count = 0
    trailer = None
    for line in lines:
        if trailer is not None:
            raise ValueError('archive has data after the trailer')
        value = _json_value(line)
        if type(value) is list and len(value) == 3 and value[0] == 'end':
            if type(value[1]) is not int or not (0 <= value[1] <= ARCHIVE_EVENTS_MAX):
                raise ValueError('archive trailer count is invalid')
            if (type(value[2]) is not str
                    or SIGNATURE.fullmatch(value[2]) is None):
                raise ValueError('archive trailer digest is invalid')
            trailer = value
            continue

        if type(value) is not list or len(value) != 4:
            raise ValueError('archive event line is invalid')
        sender, event, encoded, state = value
        if (type(sender) is not str or IDENTIFIER.fullmatch(sender) is None
                or type(event) is not str or IDENTIFIER.fullmatch(event) is None):
            raise ValueError('archive event identity is invalid')
        if state not in ('pending', 'committed') or type(state) is not str:
            raise ValueError('archive event state is invalid')
        if (sender, event) in seen:
            raise ValueError('archive contains a duplicate event identity')
        seen.add((sender, event))
        body = _decode_base64(encoded)
        offset = spool.tell()
        spool.write(body)
        records.append((sender, event, state, offset, len(body)))
        digest.update(line + b'\n')
        count += 1
        if count > ARCHIVE_EVENTS_MAX:
            raise ValueError('archive contains more than 4096 events')

    if trailer is None:
        raise ValueError('archive is truncated (missing trailer)')
    if trailer[1] != count:
        raise ValueError('archive trailer count does not match its events')
    if trailer[2] != digest.hexdigest():
        raise ValueError('archive trailer digest does not match its events')
    return records


def _read_spool(spool, offset, length):
    spool.seek(offset)
    chunks = []
    remaining = length
    while remaining:
        chunk = spool.read(min(remaining, _SCRATCH_READ))
        if not chunk:
            raise ValueError('restore spool is truncated')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _read_body(db, sender, event):
    rows = db.execute(
        'SELECT body FROM events WHERE sender = ? AND event = ?',
        (sender, event)).fetchall()
    return rows[0][0]



def _encode_event_line(sender, event, body, state):
    encoded = base64.b64encode(body).decode('ascii')
    return json.dumps([sender, event, encoded, state],
                      separators=(',', ':')).encode('utf-8') + b'\n'


def _claimed(db, sender, event, now):
    rows = db.execute(
        'SELECT 1 FROM claims AS c JOIN claim_items AS i ON i.token = c.token '
        'WHERE i.sender = ? AND i.event = ? AND c.status = \'active\' '
        'AND ? < c.issued_at + c.ttl LIMIT 1',
        (sender, event, now)).fetchall()
    return bool(rows)


def _write_all(sink, data):
    data = bytes(data)
    total = len(data)
    written = 0
    while written < total:
        result = sink.write(data[written:])
        if result is None:
            return
        if result <= 0:
            raise OSError('archive sink accepted no data')
        written += result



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
