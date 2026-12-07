"""Authenticate and persist webhook events from configured senders.

In addition to signature verification and durable deduplication, ``Inbox``
tracks a byte budget over *pending* events, supports bounded prefix claims
with durable leases and atomic prefix acknowledgement, and can export/merge
JSON Lines disaster-recovery archives while both sides keep accepting events.
All operations are safe for concurrent processes sharing one SQLite database.

``ShardedInbox`` routes one HTTP entry across several independent ``Inbox``
shards through a persistent catalog: senders have a current owner shard,
every ``(sender, event)`` identity is pinned to its original receiving shard,
and the catalog coordinates cross-process deduplication and crash recovery
without storing event bodies.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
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

# Sharded ingress limits and lock budgets.  Shard accesses use a short busy
# timeout so a database held by an exclusive lock surfaces as 503 within the
# two-second contract instead of stalling a healthy sibling shard.
SHARD_COUNT_MIN = 2
SHARD_COUNT_MAX = 16
SHARD_BUSY_MS = 1000
DIRECTORY_BUSY_MS = 2000

# Ordered cross-shard consumption.  The ordered queue is built purely inside
# the directory catalog: the catalog records per-sender sequence positions and
# leases but never an event body.  At most this many *new* (post-upgrade)
# identities are tracked per directory; legacy rows never count against it.
ORDERED_IDENTITIES_MAX = 100_000
# A locked shard must make its sender skippable within two seconds.  The
# shard lock waits share this one budget; the remaining tenth of a second
# reserves directory transactions and connection overhead.
ORDERED_LOCK_BUDGET_SECONDS = 1.9
# A still-registered instance whose heartbeat is older than this is treated as
# dead, so its interrupted receipt attempt counts as ended.
INSTANCE_STALE_SECONDS = 1.0
INSTANCE_HEARTBEAT_SECONDS = 0.2
_ORDERED_TOKEN_PREFIX = 'ord-'

_MAPPING_META_KEY = 'shard-mapping-v1'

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


def _accept_event_in_tx(db, sender, event, body, capacity):
    """Arbitrate one verified identity inside an open ``BEGIN IMMEDIATE`` txn.

    This is the single acceptance core shared by ``Inbox.accept`` and
    ``ShardedInbox``: duplicate identities are arbitrated against the real
    stored body before any capacity check; a brand-new identity is inserted
    together with its subscriber fanout in this one transaction.  Returns the
    HTTP-style status (201/200/409/503).  The caller owns the commit.
    """
    charge = _charge(body)
    existing = db.execute(
        'SELECT body FROM events WHERE sender=? AND event=?', (sender, event)
    ).fetchone()
    if existing is not None:
        return 200 if existing[0] == body else 409
    if capacity is not None:
        used = db.execute(
            "SELECT COALESCE(SUM(max(1, length(body))), 0) "
            "FROM events WHERE state='pending'"
        ).fetchone()[0]
        if used + charge > capacity:
            return 503
    cur = db.execute(
        'INSERT INTO events(sender, event, body, state) '
        "VALUES (?, ?, ?, 'pending')",
        (sender, event, body))
    # Fanout shares this exact transaction/commit point: the active route
    # table read here decides every recipient.
    _fanout_event(db, sender, event, cur.lastrowid)
    return 201


def _shard_accept(path, sender, event, body):
    """Run :func:`_accept_event_in_tx` against one shard file.

    Uses a short busy timeout so an exclusively locked shard raises
    ``sqlite3.OperationalError`` after about one second; the shard schema is
    expected to exist because shards are initialized ``Inbox`` databases.
    """
    conn = sqlite3.connect(path, timeout=SHARD_BUSY_MS / 1000.0,
                           isolation_level=None)
    try:
        conn.execute(f'PRAGMA busy_timeout={SHARD_BUSY_MS}')
        conn.execute('BEGIN IMMEDIATE')
        try:
            capacity_row = conn.execute(
                "SELECT value FROM meta WHERE key='capacity'").fetchone()
            capacity = capacity_row[0] if capacity_row is not None else None
            status = _accept_event_in_tx(
                conn, sender, event, body, capacity)
            conn.execute('COMMIT')
        except BaseException:
            try:
                conn.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            raise
        return status
    finally:
        conn.close()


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
        with self._transaction() as db:
            result = _accept_event_in_tx(
                db, sender, event, body, self._capacity)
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
        return _fanout_event(db, sender, event, rowid)

    def _append_delivery(self, db, pair_id, rowid):
        return _append_delivery(db, pair_id, rowid)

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


def _fanout_event(db, sender, event, rowid):
    """Assign one newly inserted event to all routes active in ``db``.

    The caller's transaction owns the event insert; reading ``routes`` here
    and inserting the assignments in the same transaction gives the single
    commit point required by the contract.  Each active subscriber appears
    once, so overlapping selectors never duplicate a delivery.  Shared by
    ``Inbox`` and ``ShardedInbox`` so a shard's fanout semantics are exactly
    the standalone inbox behaviour.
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
                _append_delivery(db, pair_id, rowid)
                break


def _append_delivery(db, pair_id, rowid):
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


# --- Multi-part grouped projections ----------------------------------------
# A projection is a separate local SQLite database that consumes the delivery
# stream of one bound ``(subscriber, generation)`` pair of an :class:`Inbox`.
# Each delivery body is a UTF-8 JSON object describing one part of a
# multi-part update group; the projection assembles groups, validates them
# and settles publishable groups against its own key/version table.  Source
# deliveries are only acknowledged in the inbox once the projection has taken
# durable responsibility for them.
PROJ_GROUP_MAX = 2048
PROJ_EXPECT_MAX = 2 ** 31 - 2
PROJ_FETCH_BATCH = 64
_PROJ_LOCK_SUFFIX = '.pump.lock'

_PROJ_DDL = (
    # One row per known group; ``state`` is its terminal outcome while open.
    'CREATE TABLE IF NOT EXISTS proj_groups ('
    'sender TEXT NOT NULL, grp TEXT NOT NULL, '
    "state TEXT NOT NULL DEFAULT 'open', "
    'count INTEGER NOT NULL, first_pos INTEGER NOT NULL, '
    'complete_pos INTEGER, '
    'PRIMARY KEY(sender, grp)) WITHOUT ROWID',
    # One row per (group, part index) ever durably taken over.  The unique
    # index makes identical retries count once; a second part carrying the
    # same index but different content terminates the group as invalid.
    'CREATE TABLE IF NOT EXISTS proj_parts ('
    'sender TEXT NOT NULL, grp TEXT NOT NULL, idx INTEGER NOT NULL, '
    'pos INTEGER NOT NULL, key TEXT NOT NULL, expect INTEGER NOT NULL, '
    'value TEXT NOT NULL, '
    'PRIMARY KEY(sender, grp, idx)) WITHOUT ROWID',
    # The projected key/value store with optimistic version numbers.
    'CREATE TABLE IF NOT EXISTS proj_kv ('
    'key TEXT PRIMARY KEY, version INTEGER NOT NULL, value TEXT NOT NULL) '
    'WITHOUT ROWID',
    # Every delivery position the projection has taken over, including
    # malformed ones, so the source stream may be durably acknowledged.
    'CREATE TABLE IF NOT EXISTS proj_taken ('
    'pos INTEGER PRIMARY KEY) WITHOUT ROWID',
    'CREATE TABLE IF NOT EXISTS proj_meta (key TEXT PRIMARY KEY, value TEXT)',
)


class ProjectionBusy(RuntimeError):
    """Raised when another process already runs ``pump`` for a projection."""


def _parse_part(body):
    """Validate one delivery body as a multi-part group part.

    Returns ``(group, index, count, key, expect, value)`` or ``None`` when
    the body does not match the exact six-field contract.  Strict
    ``type(...) is int`` checks deliberately reject booleans; duplicate JSON
    keys and any non-object structure are also rejected.
    """
    if not isinstance(body, (bytes, bytearray)):
        return None
    try:
        text = bytes(body).decode('utf-8')
    except UnicodeDecodeError:
        return None

    top_level = {}
    depth = 0

    def hook(pairs):
        nonlocal depth
        depth += 1
        if depth == 1:
            names = [name for name, _value in pairs]
            if len(names) != len(set(names)):
                raise ValueError('duplicate JSON object key')
            top_level.clear()
            top_level.update(dict(pairs))
        return dict(pairs)

    try:
        document = json.loads(text, object_pairs_hook=hook)
    except (ValueError, TypeError, RecursionError):
        return None
    if type(document) is not dict or set(top_level) != {
            'group', 'index', 'count', 'key', 'expect', 'value'}:
        return None
    group = top_level['group']
    index = top_level['index']
    count = top_level['count']
    key = top_level['key']
    expect = top_level['expect']
    value = top_level['value']
    if (type(group) is not str or IDENTIFIER.fullmatch(group) is None
            or type(key) is not str or IDENTIFIER.fullmatch(key) is None):
        return None
    if (type(count) is not int or not (1 <= count <= PROJ_GROUP_MAX)
            or type(index) is not int or not (0 <= index < count)
            or type(expect) is not int or not (0 <= expect <= PROJ_EXPECT_MAX)):
        return None
    if type(value) is not str:
        return None
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return None
    return group, index, count, key, expect, value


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


# --- Sharded routing -------------------------------------------------------

_DIR_DDL = (
    'CREATE TABLE IF NOT EXISTS shard_map ('
    'name TEXT PRIMARY KEY, path TEXT NOT NULL, pos INTEGER NOT NULL UNIQUE)',
    'CREATE TABLE IF NOT EXISTS shard_meta ('
    'key TEXT PRIMARY KEY, value TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS owners ('
    'sender TEXT PRIMARY KEY, shard TEXT NOT NULL, updated_at REAL NOT NULL)',
    # One row per global (sender, event) identity.  The row is the cross-shard
    # arbitration point: its ``shard`` is the identity's original receiving
    # shard and every later request for the identity is routed there, never
    # to the sender's current owner.  ``phase='claim'`` means the directory
    # coordination row is committed while the shard receipt may still be in
    # flight (or the process may have died in the callback window);
    # ``phase='located'`` is set only after the shard transaction committed.
    # ``seq``/``instance_id``/``ordered_state`` power the ordered consumer;
    # legacy rows keep NULL sequence positions and never join an ordered
    # queue.  No body bytes are ever stored here.
    'CREATE TABLE IF NOT EXISTS identity_locations ('
    'sender TEXT NOT NULL, event TEXT NOT NULL, shard TEXT NOT NULL, '
    "phase TEXT NOT NULL CHECK(phase IN ('claim','located')), "
    'attempt TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL, '
    'seq INTEGER, instance_id TEXT, '
    "ordered_state TEXT NOT NULL DEFAULT 'located', "
    'PRIMARY KEY(sender, event))',
    'CREATE INDEX IF NOT EXISTS idx_identity_locations_shard '
    'ON identity_locations(shard)',
    # One active ordered lease per sender at any time.  The lease pins the
    # exact head identity it handed out; acknowledgement touches only the
    # catalog, never the body's original shard.
    'CREATE TABLE IF NOT EXISTS order_leases ('
    'token TEXT PRIMARY KEY, sender TEXT NOT NULL, event TEXT NOT NULL, '
    'shard TEXT NOT NULL, issued_at INTEGER NOT NULL, ttl INTEGER NOT NULL, '
    "status TEXT NOT NULL CHECK(status IN ('active','ended')))",
    'CREATE UNIQUE INDEX IF NOT EXISTS idx_order_leases_open_sender '
    "ON order_leases(sender) WHERE status = 'active'",
    # Liveness of the process that owns an in-flight receipt attempt.  Rows
    # are registered on construction (or first need) and removed on close;
    # a stale heartbeat proves an interrupted attempt has ended.
    'CREATE TABLE IF NOT EXISTS order_instances ('
    'instance_id TEXT PRIMARY KEY, heartbeat REAL NOT NULL)',
)


class ShardedInbox:
    """Route verified webhook events across several independent ``Inbox`` shards.

    ``directory`` is the path of the persistent routing catalog database;
    ``shards`` maps 2..16 valid shard names (event-identifier rule) to the
    distinct paths of already-initialized :class:`Inbox` databases.  The
    catalog stores the sender→owner table and the ``(sender, event)``→shard
    location index plus coordination state; it never stores event bodies.

    The object exposes the same ``accept(sender, event, body)`` status
    contract as :class:`Inbox`, so it can be passed directly to
    :func:`handler`.  Shard databases keep being used directly through
    :class:`Inbox` for claim/ack, subscriptions and archives.  Every operation
    opens its own short-lived SQLite connections, so several independent
    processes can receive and switch concurrently.
    """

    def __init__(self, directory, shards, *, after_receipt=None,
                 before_receipt=None):
        if not isinstance(shards, dict):
            raise ValueError('shards must be a dict of shard name to Inbox path')
        if not (SHARD_COUNT_MIN <= len(shards) <= SHARD_COUNT_MAX):
            raise ValueError(
                f'shards must contain between {SHARD_COUNT_MIN} and '
                f'{SHARD_COUNT_MAX} distinct shards')
        if after_receipt is not None and not callable(after_receipt):
            raise ValueError('after_receipt must be callable or None')
        if before_receipt is not None and not callable(before_receipt):
            raise ValueError('before_receipt must be callable or None')

        normalized = {}
        ordered = []
        seen_paths = set()
        for name, path in shards.items():
            _check_identifier(name, 'shard name')
            if isinstance(path, bytes) or not isinstance(path, (str, os.PathLike)):
                raise ValueError('shard path must be a string or path-like')
            path_text = os.fspath(path)
            if not path_text:
                raise ValueError('shard path must not be empty')
            absolute = os.path.abspath(path_text)
            if absolute in seen_paths:
                raise ValueError('shard library paths must be mutually distinct')
            seen_paths.add(absolute)
            normalized[name] = absolute
            ordered.append((name, absolute))

        if isinstance(directory, bytes) or not isinstance(
                directory, (str, os.PathLike)):
            raise ValueError('directory must be a database path string')
        self.directory = os.path.abspath(os.fspath(directory))
        parent = os.path.dirname(self.directory)
        if parent:
            os.makedirs(parent, exist_ok=True)

        self._shard_paths = normalized
        self._shard_order = tuple(name for name, _path in ordered)
        self._after_receipt = after_receipt
        self._before_receipt = before_receipt

        # Liveness identity for receipt attempts started from this process.
        self._instance_id = 'ins-' + secrets.token_hex(16)
        self._closed = False
        self._heartbeat_lock = threading.Lock()

        # The catalog is the only database this constructor touches; shard
        # files are opened lazily so reopening never waits on an unavailable
        # (e.g. exclusively locked) old shard.
        conn = sqlite3.connect(self.directory,
                               timeout=DIRECTORY_BUSY_MS / 1000.0,
                               isolation_level=None)
        try:
            conn.execute(f'PRAGMA busy_timeout={DIRECTORY_BUSY_MS}')
            conn.execute('BEGIN IMMEDIATE')
            for ddl in _DIR_DDL:
                conn.execute(ddl)

            # Upgrade older catalogs in place: identities accepted before the
            # ordered capability keep NULL sequence/instance columns and an
            # implicit 'located' state, so they never enter an ordered queue.
            columns = {row[1] for row in conn.execute(
                'PRAGMA table_info(identity_locations)')}
            if 'seq' not in columns:
                conn.execute(
                    'ALTER TABLE identity_locations ADD COLUMN '
                    'seq INTEGER')
            if 'instance_id' not in columns:
                conn.execute(
                    'ALTER TABLE identity_locations ADD COLUMN '
                    'instance_id TEXT')
            if 'ordered_state' not in columns:
                conn.execute(
                    'ALTER TABLE identity_locations ADD COLUMN '
                    "ordered_state TEXT NOT NULL DEFAULT 'located'")
            # Register this process and take an initial heartbeat before the
            # constructor returns, so any attempt it starts is immediately
            # provably alive.
            conn.execute(
                'INSERT INTO order_instances(instance_id, heartbeat) '
                'VALUES (?, ?)',
                (self._instance_id, time.time()))

            canonical = json.dumps(ordered, separators=(',', ':'))
            stored = conn.execute(
                'SELECT value FROM shard_meta WHERE key = ?',
                (_MAPPING_META_KEY,)).fetchone()
            if stored is None:
                conn.execute(
                    'INSERT INTO shard_meta(key, value) VALUES (?, ?)',
                    (_MAPPING_META_KEY, canonical))
                for pos, (name, path) in enumerate(ordered):
                    conn.execute(
                        'INSERT INTO shard_map(name, path, pos) VALUES (?, ?, ?)',
                        (name, path, pos))
            else:
                try:
                    stored_pairs = json.loads(stored[0])
                except (ValueError, TypeError):
                    raise ValueError(
                        'the stored shard mapping is corrupt') from None
                stored_map = {}
                if not isinstance(stored_pairs, list):
                    raise ValueError('the stored shard mapping is invalid')
                for item in stored_pairs:
                    if (not isinstance(item, list) or len(item) != 2
                            or not all(isinstance(part, str) for part in item)):
                        raise ValueError('the stored shard mapping is invalid')
                    stored_map[item[0]] = item[1]
                # A mapping is the name→path correspondence; dict equality
                # ignores insertion order while still detecting any change.
                if stored_map != normalized:
                    raise ValueError(
                        'the shard mapping differs from the mapping stored in '
                        'the directory database')
                table_rows = dict(conn.execute(
                    'SELECT name, path FROM shard_map').fetchall())
                if table_rows != normalized:
                    raise ValueError(
                        'the shard map table does not match the stored mapping')
            conn.execute('COMMIT')
        except BaseException:
            try:
                conn.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop, name='sharded-inbox-heartbeat',
            daemon=True)
        self._heartbeat_thread.start()

    def _heartbeat_loop(self):
        # Keep the directory row fresh so concurrent consumers know a receipt
        # attempt paused in a callback is still owned by a live process.
        while not self._heartbeat_stop.wait(INSTANCE_HEARTBEAT_SECONDS):
            with self._heartbeat_lock:
                if self._closed:
                    return
                try:
                    with self._directory_transaction() as db:
                        db.execute(
                            'UPDATE order_instances SET heartbeat = ? '
                            'WHERE instance_id = ?',
                            (time.time(), self._instance_id))
                except sqlite3.Error:
                    # A missed heartbeat is retried on the next tick; the
                    # stale threshold only matters to other processes.
                    continue

    def close(self):
        """Deregister this process and stop its heartbeat thread.

        Idempotent.  After ``close``, receipt attempts owned by this instance
        count as ended, allowing an interrupted identity to be reconciled by
        another process.
        """
        with self._heartbeat_lock:
            if self._closed:
                return
            self._closed = True
        self._heartbeat_stop.set()
        self._heartbeat_thread.join(timeout=2)
        try:
            with self._directory_transaction() as db:
                db.execute(
                    'DELETE FROM order_instances WHERE instance_id = ?',
                    (self._instance_id,))
        except sqlite3.Error:
            # A hard-exited process leaves a row that the stale-heartbeat
            # rule still detects; failure here must not mask normal shutdown.
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    @contextmanager
    def _directory_transaction(self):
        conn = sqlite3.connect(self.directory,
                               timeout=DIRECTORY_BUSY_MS / 1000.0,
                               isolation_level=None)
        try:
            conn.execute(f'PRAGMA busy_timeout={DIRECTORY_BUSY_MS}')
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

    def set_owner(self, sender, shard):
        """Atomically and durably set the current receiving shard for a sender.

        Both names must follow the event-identifier rule and ``shard`` must
        be one of the configured shard names; failures raise ``ValueError``
        without changing the table.  Existing identities stay pinned to their
        original shard; only identities first seen after the commit use the
        new owner.
        """
        _check_identifier(sender, 'sender')
        _check_identifier(shard, 'shard name')
        if shard not in self._shard_paths:
            raise ValueError(f'unknown shard: {shard!r}')
        now = time.time()
        with self._directory_transaction() as db:
            # owners has only the sender primary key; REPLACE is an atomic
            # upsert and needs no modern SQLite UPSERT support.
            db.execute(
                'INSERT OR REPLACE INTO owners(sender, shard, updated_at) '
                'VALUES (?, ?, ?)',
                (sender, shard, now))

    def accept(self, sender, event, body):
        """Accept a verified event through the sharded routing layer.

        Returns the same HTTP-style status as :meth:`Inbox.accept`: 201 for a
        new identity, 200 for a byte-identical retry of the original body,
        409 for a conflicting body and 503 when no owner is configured, the
        selected shard is unavailable/locked or full.  Operational failures
        while touching SQLite are always reported as 503 rather than raised
        so the HTTP handler can answer.
        """
        try:
            return self._accept(sender, event, body)
        except sqlite3.Error:
            return 503

    def _accept(self, sender, event, body):
        decision = self._directory_claim(sender, event)
        kind = decision[0]
        if kind == 'no-owner':
            return 503
        if kind == 'quota':
            # The ordered catalog reached its 100 000 new-identity budget.
            return 503
        kind, shard, attempt, is_claim_owner = decision

        if is_claim_owner and self._before_receipt is not None:
            # The catalog coordination row is already committed but no shard
            # connection (and therefore no shard write lock) is open yet.  A
            # process paused or killed here holds no library write lock and
            # leaves no body behind.
            self._before_receipt(sender, event, shard)

        # Every request for a known identity uses the row's original shard;
        # only a brand-new identity (the 'claimed' branch) used the owner
        # resolved at claim time.
        path = self._shard_paths[shard]
        try:
            status = _shard_accept(path, sender, event, body)
        except sqlite3.Error:
            # The claiming attempt itself failed to reach its shard.  Release
            # its coordination row so a later retry (possibly after an owner
            # switch) can claim fresh; requests that merely observed an
            # existing claim must never delete another attempt's row.
            if is_claim_owner:
                self._release_claim(sender, event, attempt)
            return 503

        if status == 201:
            # The new event and all of its fanout are durably committed in
            # the shard.  The test hook runs exactly here, before the
            # directory location is finalised and before 201 is returned.
            # A process exit inside the hook leaves a 'claim' row plus a
            # durable shard event; a later request reconciles both.
            if self._after_receipt is not None:
                self._after_receipt(sender, event, shard)
            self._mark_located(sender, event, shard)
        elif status in (200, 409):
            # The real body was read from the pinned original shard: this is
            # a retry, a concurrent duplicate or crash recovery.  Make sure
            # the coordination row reflects the settled location.
            self._mark_located(sender, event, shard)
        else:
            # 503 is a capacity rejection with no persisted event.  The
            # claimer releases its row so the identity can be retried after
            # capacity recovers or the owner is moved to another shard.
            if is_claim_owner:
                self._release_claim(sender, event, attempt)
        return status

    def _directory_claim(self, sender, event):
        """Return ``(kind, shard, attempt, is_claim_owner)``.

        The directory write transaction serialises the global arbitration:
        exactly one request inserts the coordination row for an identity;
        every concurrent or later request observes the existing pinned shard.
        A brand-new identity also receives the next per-sender ordered
        sequence position, so the ordered queue follows receipt order across
        owner switches.  ``kind == 'quota'`` means the 100 000-new-identity
        catalog budget is exhausted and no row was inserted.
        """
        with self._directory_transaction() as db:
            row = db.execute(
                'SELECT shard, attempt, phase FROM identity_locations '
                'WHERE sender = ? AND event = ?',
                (sender, event)).fetchone()
            if row is not None:
                return ('existing', row[0], row[1], False)
            owner = db.execute(
                'SELECT shard FROM owners WHERE sender = ?', (sender,)).fetchone()
            if owner is None:
                return ('no-owner', None, None, False)
            total = db.execute(
                'SELECT COUNT(*) FROM identity_locations WHERE seq IS NOT NULL'
            ).fetchone()[0]
            if total >= ORDERED_IDENTITIES_MAX:
                return ('quota', None, None, False)
            shard = owner[0]
            attempt = 'att-' + secrets.token_hex(16)
            now = time.time()
            next_seq = db.execute(
                'SELECT COALESCE(MAX(seq), 0) + 1 FROM identity_locations '
                'WHERE sender = ?', (sender,)).fetchone()[0]
            db.execute(
                'INSERT INTO identity_locations('
                'sender, event, shard, phase, attempt, created_at, updated_at, '
                'seq, instance_id, ordered_state) '
                "VALUES (?, ?, ?, 'claim', ?, ?, ?, ?, ?, 'queued')",
                (sender, event, shard, attempt, now, now,
                 next_seq, self._instance_id))
            return ('claimed', shard, attempt, True)

    def _mark_located(self, sender, event, shard):
        with self._directory_transaction() as db:
            db.execute(
                "UPDATE identity_locations SET phase = 'located', shard = ?, "
                'updated_at = ? WHERE sender = ? AND event = ? '
                "AND phase = 'claim'",
                (shard, time.time(), sender, event))

    def _release_claim(self, sender, event, attempt):
        with self._directory_transaction() as db:
            db.execute(
                'DELETE FROM identity_locations '
                "WHERE sender = ? AND event = ? AND phase = 'claim' "
                'AND attempt = ?',
                (sender, event, attempt))

    # ------------------------------------------------------------------
    # Ordered cross-shard consumption
    # ------------------------------------------------------------------
    def claim_ordered(self, senders, *, now, ttl=30):
        """Claim the head event of the first ready sender in argument order.

        The ordered queue is independent of every shard's own
        :meth:`Inbox.claim`/:meth:`Inbox.ack` leases and subscriptions.  Each
        sender delivers at most one in-flight event: its queue head blocks all
        later events until it is acknowledged, its lease expires or (for an
        interrupted receipt) it is provably empty.  Returns
        ``(token, (sender, event, body))`` or ``None`` when no sender can
        deliver.  A shard blocked by an exclusive lock makes its sender skip
        within the two-second budget so healthy senders still deliver.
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
        _strict_int(now, 0, NOW_MAX, 'now')
        _strict_int(ttl, 1, TTL_MAX, 'ttl')

        # Shared wall-clock budget for shard lock waits: an exclusively locked
        # shard skips its sender within two seconds even when several senders
        # are blocked, while directory arbitration stays outside this budget.
        deadline = time.monotonic() + ORDERED_LOCK_BUDGET_SECONDS
        for sender in senders:
            result = self._claim_one_ordered(sender, now, ttl, deadline)
            if result is not None:
                return result
        return None

    def _claim_one_ordered(self, sender, now, ttl, deadline):
        """Resolve and lease one queue head for ``sender``; ``None`` to skip."""
        while True:
            with self._directory_transaction() as db:
                # An unexpired lease means the sender's head is in flight.
                occupied = db.execute(
                    "SELECT 1 FROM order_leases WHERE sender = ? "
                    "AND status = 'active' AND ? < issued_at + ttl LIMIT 1",
                    (sender, now)).fetchone()
                if occupied is not None:
                    return None
                head = db.execute(
                    'SELECT event, shard, phase, attempt, instance_id '
                    'FROM identity_locations '
                    'WHERE sender = ? AND seq IS NOT NULL '
                    "AND ordered_state = 'queued' ORDER BY seq ASC LIMIT 1",
                    (sender,)).fetchone()
                if head is None:
                    return None
                event, shard, phase, attempt, instance_id = head
                # Liveness only decides what an *empty* original shard means.
                attempt_ended = phase != 'claim' or not self._attempt_alive(
                    db, instance_id)

            # Read the pinned original shard directly.  A body that committed
            # before an interruption is deliverable even while the receipt
            # attempt's location finalisation is still unfinished; a locked
            # shard skips this sender so healthy siblings can proceed.
            try:
                body = self._read_shard_event(shard, sender, event, deadline)
            except sqlite3.Error:
                return None

            if body is None:
                if phase == 'claim' and attempt_ended:
                    # The attempt has ended and the readable original shard
                    # holds no body: the uncommitted receipt is skipped and
                    # its retry is arbitrated through the current owner.
                    if self._vacate_claim(sender, event, attempt):
                        continue
                # An alive attempt may still commit its body, and a 'located'
                # row without a body would break the pin: hold the sender.
                return None
            break

        if phase == 'claim':
            # The body did commit before the interruption; reconcile the
            # coordination row without touching the shard again.
            self._mark_located(sender, event, shard)

        with self._directory_transaction() as db:
            # Sweep an expired lease so the unique active-per-sender index
            # does not reject the replacement, then re-check the live state.
            db.execute(
                "UPDATE order_leases SET status = 'ended' "
                "WHERE sender = ? AND status = 'active' "
                'AND ? >= issued_at + ttl', (sender, now))
            occupied = db.execute(
                "SELECT 1 FROM order_leases WHERE sender = ? "
                "AND status = 'active' LIMIT 1", (sender,)).fetchone()
            if occupied is not None:
                return None
            current = db.execute(
                'SELECT event FROM identity_locations '
                'WHERE sender = ? AND seq IS NOT NULL '
                "AND ordered_state = 'queued' ORDER BY seq ASC LIMIT 1",
                (sender,)).fetchone()
            if current is None or current[0] != event:
                # Another process acknowledged or vacated this head first.
                return None
            token = _ORDERED_TOKEN_PREFIX + secrets.token_hex(16)
            try:
                db.execute(
                    'INSERT INTO order_leases('
                    'token, sender, event, shard, issued_at, ttl, status) '
                    "VALUES (?, ?, ?, ?, ?, ?, 'active')",
                    (token, sender, event, shard, now, ttl))
            except sqlite3.IntegrityError:
                # Lost the race for the single active lease (or a token
                # collision); the directory rollback leaves no state behind.
                return None
        return token, (sender, event, body)

    def ack_ordered(self, token, *, now):
        """Acknowledge an ordered lease using only the directory catalog.

        Returns ``'committed'`` for a known, still-active and unexpired lease;
        unknown, ended or expired tokens return ``'stale'`` and change
        nothing.  No original shard is opened.  Invalid arguments raise
        ``ValueError``.
        """
        if type(token) is not str:
            raise ValueError('token must be a string')
        _strict_int(now, 0, NOW_MAX, 'now')

        with self._directory_transaction() as db:
            row = db.execute(
                'SELECT status, issued_at, ttl, sender, event '
                'FROM order_leases WHERE token = ?', (token,)).fetchone()
            if row is None:
                return 'stale'
            status, issued_at, ttl, sender, event = row
            if status == 'ended' or now >= issued_at + ttl:
                return 'stale'
            db.execute(
                "UPDATE order_leases SET status = 'ended' WHERE token = ?",
                (token,))
            db.execute(
                "UPDATE identity_locations SET ordered_state = 'done' "
                'WHERE sender = ? AND event = ?', (sender, event))
            return 'committed'

    def _attempt_alive(self, db, instance_id):
        """Whether an in-flight receipt attempt's owning process looks alive.

        A missing instance row (deregistered on close, never registered by a
        legacy writer, or unknown after restart) or a stale heartbeat proves
        the attempt has ended.
        """
        if not instance_id:
            return False
        row = db.execute(
            'SELECT heartbeat FROM order_instances WHERE instance_id = ?',
            (instance_id,)).fetchone()
        if row is None:
            return False
        return row[0] >= time.time() - INSTANCE_STALE_SECONDS

    def _read_shard_event(self, shard, sender, event, deadline):
        """Read one immutable body from a shard with a deadline-bounded wait.

        Returns the body bytes, ``None`` when the shard is readable but the
        event is absent, or raises ``sqlite3.Error`` when an exclusive lock
        blocks the read within the remaining budget.
        """
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise sqlite3.OperationalError('ordered shard budget exhausted')
        timeout = min(SHARD_BUSY_MS / 1000.0, remaining)
        path = self._shard_paths[shard]
        conn = sqlite3.connect(path, timeout=timeout, isolation_level=None)
        try:
            conn.execute(f'PRAGMA busy_timeout={int(timeout * 1000)}')
            row = conn.execute(
                'SELECT body FROM events WHERE sender = ? AND event = ?',
                (sender, event)).fetchone()
        finally:
            conn.close()
        return None if row is None else bytes(row[0])

    def _vacate_claim(self, sender, event, attempt):
        """Delete a proven-empty interrupted identity.

        The liveness proof is re-checked inside this same transaction so that
        "the attempt has ended" and "skip its identity" stay atomic: a process
        whose heartbeat is fresh again cannot have its row removed underneath
        a still-running receipt.  Returns whether a row was deleted.
        """
        with self._directory_transaction() as db:
            row = db.execute(
                'SELECT instance_id FROM identity_locations '
                "WHERE sender = ? AND event = ? AND phase = 'claim' "
                'AND attempt = ? AND seq IS NOT NULL',
                (sender, event, attempt)).fetchone()
            if row is None or self._attempt_alive(db, row[0]):
                return False
            cursor = db.execute(
                'DELETE FROM identity_locations '
                "WHERE sender = ? AND event = ? AND phase = 'claim' "
                'AND attempt = ? AND seq IS NOT NULL',
                (sender, event, attempt))
            return cursor.rowcount > 0



# --- Projection implementation ---------------------------------------------

def _proj_connect(path):
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.execute('PRAGMA busy_timeout=10000')
    # WAL lets other processes read get()/outcome() while a pump holds a
    # write transaction; FULL sync makes every takeover/outcome durable
    # before the corresponding source delivery is confirmed.
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=FULL')
    return conn


class Projection:
    """Local grouped projection of one bound subscriber generation.

    ``Projection(inbox, path, subscriber, generation, *, after_publish=None)``
    binds a projection database at ``path`` to the ``(subscriber,
    generation)`` delivery pair of ``inbox`` (an :class:`Inbox` handle or its
    database path).  The bound generation exists solely for projection
    consumption: :meth:`pump` is its only consumer.  At most one
    :meth:`pump` runs per projection at a time, enforced across processes
    with an advisory file lock (a second attempt raises
    :class:`ProjectionBusy`).  Other processes may open the projection and
    read :meth:`get`/:meth:`outcome` at any time, and a projection reopens
    with the original arguments after the owning process exits.
    """

    def __init__(self, inbox, path, subscriber, generation, *,
                 after_publish=None):
        if isinstance(inbox, Inbox):
            inbox_path = inbox.path
        elif isinstance(inbox, (str, os.PathLike)) and not isinstance(inbox, bytes):
            inbox_path = os.fspath(inbox)
        else:
            raise ValueError('inbox must be an Inbox handle or a database path')
        if isinstance(path, bytes) or not isinstance(path, (str, os.PathLike)):
            raise ValueError('projection path must be a string or path-like')
        _check_identifier(subscriber, 'subscriber')
        _strict_int(generation, 1, MAX_GENERATION, 'generation')
        if after_publish is not None and not callable(after_publish):
            raise ValueError('after_publish must be callable or None')

        self.inbox_path = os.path.abspath(inbox_path)
        self.path = os.path.abspath(os.fspath(path))
        self.subscriber = subscriber
        self.generation = generation
        self._after_publish = after_publish
        # An Inbox handle on the source database supplies the existing batch
        # and stream machinery without duplicating its encoding logic.
        self._inbox = Inbox(self.inbox_path)
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)

        conn = _proj_connect(self.path)
        try:
            conn.execute('BEGIN IMMEDIATE')
            try:
                for ddl in _PROJ_DDL:
                    conn.execute(ddl)
                binding = {
                    'inbox': self.inbox_path,
                    'subscriber': subscriber,
                    'generation': generation,
                }
                stored = conn.execute(
                    'SELECT value FROM proj_meta WHERE key = ?',
                    ('binding',)).fetchone()
                if stored is None:
                    conn.execute(
                        'INSERT INTO proj_meta(key, value) VALUES (?, ?)',
                        ('binding', json.dumps(binding,
                                               separators=(',', ':'),
                                               ensure_ascii=False)))
                else:
                    try:
                        previous = json.loads(stored[0])
                    except (ValueError, TypeError):
                        raise ValueError(
                            'the stored projection binding is corrupt') from None
                    if previous != binding:
                        raise ValueError(
                            'projection arguments differ from the binding '
                            'stored in this database')
                conn.execute('COMMIT')
            except BaseException:
                try:
                    conn.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
                raise
        finally:
            conn.close()

    # -- read-only helpers --------------------------------------------------
    def get(self, key):
        """Return the current ``(version, value)`` for ``key`` or ``None``."""
        _check_identifier(key, 'key')
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            row = db.execute(
                'SELECT version, value FROM proj_kv WHERE key = ?',
                (key,)).fetchone()
        return None if row is None else (row[0], row[1])

    def outcome(self, sender, group):
        """Return the terminal result of group ``(sender, group)`` or ``None``.

        The result is one of ``'applied'``, ``'conflict'`` or ``'invalid'``;
        an unknown or still-open group yields ``None``.
        """
        _check_identifier(sender, 'sender')
        _check_identifier(group, 'group')
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            row = db.execute(
                "SELECT state FROM proj_groups WHERE sender = ? AND grp = ? "
                "AND state != 'open'", (sender, group)).fetchone()
        return None if row is None else row[0]

    # -- pump ---------------------------------------------------------------
    def pump(self):
        """Advance every delivery already assigned when this call began.

        The bound pair's assignment stream is snapshotted at call entry; the
        call still returns when the stream is empty or groups are waiting on
        missing parts, and deliveries assigned while pumping are left for the
        next call.  Returns the number of source deliveries processed.  Only
        one pump runs per projection at a time (across processes too); a
        concurrent attempt raises :class:`ProjectionBusy`.
        """
        lock_path = self.path + _PROJ_LOCK_SUFFIX
        with open(lock_path, 'a+') as lock_file:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ProjectionBusy(
                    'another pump is already running for this projection') \
                    from None
            try:
                return self._pump_locked()
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _pump_locked(self):
        pair_id = self._pair_id()
        # Snapshot: only deliveries assigned before the call started are in
        # scope for this pump.
        target = self._stream_length(pair_id)
        if target == 0:
            return 0

        processed = 0
        while True:
            opened = self._inbox.pull_delivery(
                self.subscriber, self.generation)
            if opened is None:
                break
            ticket, rows = opened
            # The open batch is a window over stream positions; drop entries
            # assigned after this pump's snapshot.  Parse each body exactly
            # once and thread the parsed part through span planning and
            # ingestion.
            positions = self._batch_positions(ticket)
            in_scope = []
            for index, row in enumerate(rows):
                position = positions[index]
                if position < target:
                    sender, _event, body = row
                    in_scope.append(
                        (position, sender, bytes(body),
                         _parse_part(bytes(body))))
            if not in_scope:
                break

            # Split the in-scope window into safe spans.  A span ends only
            # after the last in-window part of every group it contains: this
            # guarantees (a) a later part can still invalidate a group that
            # an earlier part momentarily completed, because the span stays
            # open until the group's last in-window part passes, and (b) each
            # terminal outcome is committed -- and its after_publish callback
            # fired -- immediately after the source delivery that triggered
            # it, and before that delivery is confirmed.
            planner = _proj_connect(self.path)
            try:
                spans = self._plan_spans(planner, in_scope)
            finally:
                planner.close()
            for span in spans:
                newly_published = []
                completed = []
                proj = _proj_connect(self.path)
                try:
                    proj.execute('BEGIN IMMEDIATE')
                    try:
                        for position, sender, _body, parsed in span:
                            if proj.execute(
                                    'SELECT 1 FROM proj_taken WHERE pos = ?',
                                    (position,)).fetchone() is not None:
                                # Replaying an unconfirmed batch after a
                                # crash: takeover and any settlement already
                                # happened, so nothing is published again.
                                continue
                            proj.execute(
                                'INSERT INTO proj_taken(pos) VALUES (?)',
                                (position,))
                            if parsed is None:
                                # A malformed delivery terminates nothing and
                                # changes no projection state beyond the
                                # durable takeover marker, yet may still be
                                # acknowledged.
                                continue
                            group, index, count, key, expect, value = parsed
                            if self._ingest(proj, position, sender, group,
                                            index, count, key, expect, value,
                                            newly_published, completed):
                                completed.append((sender, group, position))
                        # Settle every still-open completed group at the
                        # span boundary, in first-completion order.  A group
                        # that becomes terminal here is safe even though the
                        # span planner saw it as open before the transaction.
                        for sender, group, position in completed:
                            self._settle(proj, sender, group, position,
                                         newly_published)
                        proj.execute('COMMIT')
                    except BaseException:
                        try:
                            proj.execute('ROLLBACK')
                        except sqlite3.Error:
                            pass
                        raise
                finally:
                    proj.close()

                # The terminal outcomes above are durable before their
                # triggering source deliveries are confirmed; the callback
                # runs before that confirmation as well.  A process exiting
                # inside a callback leaves the outcome durable and the batch
                # unconfirmed, so a reopened pump resumes without re-applying
                # anything or reusing a stale version judgement.
                if self._after_publish is not None:
                    for sender, group, result in newly_published:
                        self._after_publish(sender, group, result)

            # Every in-scope delivery now has a durable result or a durable
            # takeover marker, so the whole source batch can be confirmed.
            self._inbox.finish_delivery(
                self.subscriber, self.generation, ticket,
                tuple(index for index in range(len(in_scope))))
            processed += len(in_scope)
            if in_scope[-1][0] >= target - 1:
                break
        return processed

    def _plan_spans(self, db, in_scope):
        """Cut a delivery window into safe transaction spans.

        A span boundary is safe after an entry only when every well-formed
        group that has appeared in the span either (a) still has more parts
        later in the window, in which case the span stays open, or (b) is
        already terminal, or (c) completes inside this window.  A group left
        genuinely incomplete (missing parts that will arrive in a later
        pump) cannot be settled or invalidated now, so it never blocks a
        boundary: its assembly is simply persisted and a later pump resumes
        it.  Malformed entries never delay a boundary.
        """
        last_seen = {}
        in_window_parts = {}
        for offset, (_position, sender, _body, parsed) in enumerate(in_scope):
            if parsed is not None:
                identity = (sender, parsed[0])
                last_seen[identity] = offset
                in_window_parts.setdefault(identity, []).append(parsed)
        spans = []
        current = []
        span_needs = set()
        for offset, entry in enumerate(in_scope):
            current.append(entry)
            _position, sender, _body, parsed = entry
            if parsed is not None:
                identity = (sender, parsed[0])
                if last_seen[identity] > offset:
                    # More parts of this group remain inside this window.
                    span_needs.add(identity)
                elif self._group_completes(db, identity,
                                           in_window_parts[identity]):
                    # Terminal already, or fully assembled inside the
                    # window: it is settled in this span and releases the
                    # boundary.
                    span_needs.discard(identity)
                # Otherwise the group is still missing parts; it holds no
                # boundary because nothing about it can become terminal yet.
            if not span_needs:
                spans.append(current)
                current = []
        if current:
            spans.append(current)
        return spans

    def _group_completes(self, db, identity, window_parts):
        """Whether a group has all its distinct indices after this window.

        Uses only stored state plus the in-window parts, without mutating
        anything (the pump's write transaction is the authority that
        applies them).
        """
        window_indices = {parsed[1] for parsed in window_parts}
        group_row = db.execute(
            'SELECT state, count FROM proj_groups WHERE sender = ? AND grp = ?',
            identity).fetchone()
        if group_row is None:
            # The group is introduced inside the window; its declared count
            # is taken from any well-formed part (all well-formed parts of a
            # valid group agree, otherwise the pump terminates it invalid).
            return len(window_indices) >= window_parts[0][2]
        if group_row[0] != 'open':
            return True  # already terminal: nothing can extend it
        count = group_row[1]
        if len(window_indices) >= count:
            return True
        stored = db.execute(
            'SELECT COUNT(*) FROM proj_parts WHERE sender = ? AND grp = ?',
            identity).fetchone()[0]
        return stored + len(window_indices) >= count

    def _pair_id(self):
        with closing(sqlite3.connect(self.inbox_path, timeout=10)) as db:
            row = db.execute(
                'SELECT id FROM route_pairs WHERE subscriber = ? '
                'AND generation = ?',
                (self.subscriber, self.generation)).fetchone()
        if row is None:
            raise ValueError(
                f'no subscription pair {(self.subscriber, self.generation)!r} '
                'exists in the inbox')
        return row[0]

    def _stream_length(self, pair_id):
        """Number of assignments in the pair's stream at this instant."""
        with closing(sqlite3.connect(self.inbox_path, timeout=10)) as db:
            length = 0
            for (data,) in db.execute(
                    'SELECT data FROM dl_chunks WHERE pair_id = ? '
                    'ORDER BY chunk_no', (pair_id,)):
                length += len(_leb_decode_all(zlib.decompress(bytes(data))))
            tail = db.execute(
                'SELECT data FROM dl_tail WHERE pair_id = ?',
                (pair_id,)).fetchone()
            if tail is not None and tail[0]:
                length += len(_leb_decode_all(bytes(tail[0])))
            return length

    def _batch_positions(self, ticket):
        """All stream positions covered by open ticket, in batch order."""
        with closing(sqlite3.connect(self.inbox_path, timeout=10)) as db:
            packed = db.execute(
                'SELECT positions FROM dl_batches WHERE token = ?',
                (ticket,)).fetchone()[0]
        return _leb_decode_all(bytes(packed))

    # -- group assembly and settlement --------------------------------------
    def _ingest(self, db, position, sender, group, index, count, key,
                expect, value, newly_published, completed):
        """Assemble one part into its group.

        Returns ``True`` when the group became fully assembled with this
        part (it is then settled by the caller at the batch boundary).
        Invalidity is terminal and recorded immediately; a group that
        completed earlier in the same batch but is invalidated later is
        removed from the pending-settlement list.
        """
        row = db.execute(
            'SELECT state, count FROM proj_groups WHERE sender = ? AND grp = ?',
            (sender, group)).fetchone()
        if row is None:
            db.execute(
                'INSERT INTO proj_groups(sender, grp, state, count, '
                'first_pos) VALUES (?, ?, ?, ?, ?)',
                (sender, group, 'open', count, position))
        elif row[0] != 'open':
            # Terminal groups never reopen: late parts, identical or not, are
            # ignored once the outcome is durable.
            return False
        elif row[1] != count:
            # An unfinished group whose part count disagrees is invalid.
            self._terminate_invalid(db, sender, group, position,
                                    newly_published, completed)
            return False

        existing = db.execute(
            'SELECT key, expect, value FROM proj_parts '
            'WHERE sender = ? AND grp = ? AND idx = ?',
            (sender, group, index)).fetchone()
        if existing is not None:
            if existing == (key, expect, value):
                return False  # an identical duplicate part counts once
            self._terminate_invalid(db, sender, group, position,
                                    newly_published, completed)
            return False

        # Different indices of one group must not update the same key.
        clash = db.execute(
            'SELECT 1 FROM proj_parts WHERE sender = ? AND grp = ? AND key = ?',
            (sender, group, key)).fetchone()
        if clash is not None:
            self._terminate_invalid(db, sender, group, position,
                                    newly_published, completed)
            return False

        db.execute(
            'INSERT INTO proj_parts(sender, grp, idx, pos, key, expect, value) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            (sender, group, index, position, key, expect, value))

        distinct = db.execute(
            'SELECT COUNT(*) FROM proj_parts WHERE sender = ? AND grp = ?',
            (sender, group)).fetchone()[0]
        if distinct > count:
            self._terminate_invalid(db, sender, group, position,
                                    newly_published, completed)
            return False
        return distinct == count

    def _terminate_invalid(self, db, sender, group, position, newly_published,
                           completed):
        current = db.execute(
            "SELECT state FROM proj_groups WHERE sender = ? AND grp = ?",
            (sender, group)).fetchone()
        if current is None or current[0] != 'open':
            return
        db.execute(
            "UPDATE proj_groups SET state = 'invalid', complete_pos = ? "
            'WHERE sender = ? AND grp = ?',
            (position, sender, group))
        newly_published.append((sender, group, 'invalid'))
        # A group that had momentarily completed earlier in this batch must
        # not be settled now that it is terminally invalid.
        completed[:] = [item for item in completed
                        if item[0] != sender or item[1] != group]

    def _settle(self, db, sender, group, position, newly_published):
        """Atomically apply or conflict a fully assembled valid group.

        Every ``expect`` is compared against the current projected version
        (a missing key reads as version 0) before any key is written, so a
        single mismatch rejects the whole group -- even matching keys stay
        untouched and it records ``conflict``.
        """
        group_row = db.execute(
            "SELECT state FROM proj_groups WHERE sender = ? AND grp = ?",
            (sender, group)).fetchone()
        if group_row is None or group_row[0] != 'open':
            return
        # Phase 1: compare every ``expect`` against the current versions,
        # streaming parts in bounded batches so a 2048-part group of 60 KiB
        # values never has to fit in memory at once.  A missing key reads as
        # version 0; one mismatch rejects the whole group.
        check_cursor = db.execute(
            'SELECT key, expect FROM proj_parts '
            'WHERE sender = ? AND grp = ? ORDER BY idx',
            (sender, group))
        matches = True
        while matches:
            batch = check_cursor.fetchmany(PROJ_FETCH_BATCH)
            if not batch:
                break
            for key, expect in batch:
                stored = db.execute(
                    'SELECT version FROM proj_kv WHERE key = ?',
                    (key,)).fetchone()
                version = 0 if stored is None else stored[0]
                if version != expect:
                    matches = False
                    break
        if matches:
            result = 'applied'
            # Phase 2: all expectations matched, so write (expect+1, value)
            # per key.  Each key appears once (a duplicate-key group would
            # have been terminated as invalid); the explicit target version
            # is the part's expect plus one, evaluated inside this one
            # transaction against the versions phase 1 observed.
            apply_cursor = db.execute(
                'SELECT key, expect, value FROM proj_parts '
                'WHERE sender = ? AND grp = ? ORDER BY idx',
                (sender, group))
            while True:
                batch = apply_cursor.fetchmany(PROJ_FETCH_BATCH)
                if not batch:
                    break
                for key, expect, value in batch:
                    db.execute(
                        'INSERT INTO proj_kv(key, version, value) '
                        'VALUES (?, ?, ?) '
                        'ON CONFLICT(key) DO UPDATE SET '
                        'version = excluded.version, value = excluded.value',
                        (key, expect + 1, value))
        else:
            result = 'conflict'
        db.execute(
            'UPDATE proj_groups SET state = ?, complete_pos = ? '
            'WHERE sender = ? AND grp = ?',
            (result, position, sender, group))
        newly_published.append((sender, group, result))
