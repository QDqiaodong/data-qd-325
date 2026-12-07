"""Acceptance tests for ordered cross-shard consumption.

Covers the migration contract for ``ShardedInbox.claim_ordered`` /
``ack_ordered``: per-sender head-of-line ordering across owner switches,
exclusive-lock skip within two seconds, interrupted-receipt reconciliation
(committed body stays queued, proven-empty attempt is skipped), the
``before_receipt`` callback boundary and unchanged HTTP retry semantics.
"""
import sqlite3
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from ingress import (
    INSTANCE_STALE_SECONDS,
    Inbox,
    ShardedInbox,
)


class _ExclusiveLock:
    """Hold a shard's SQLite write lock from another connection."""

    def __init__(self, path):
        self._conn = sqlite3.connect(path, timeout=0.1,
                                     isolation_level=None)
        self._conn.execute('PRAGMA busy_timeout=100')
        self._conn.execute('BEGIN EXCLUSIVE')

    def release(self):
        try:
            self._conn.execute('COMMIT')
        finally:
            self._conn.close()


class OrderedShardTestBase(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        base = Path(self.temp.name)
        self.east_path = str(base / 'east.db')
        self.west_path = str(base / 'west.db')
        self.dir_path = str(base / 'catalog.db')
        Inbox(self.east_path)
        Inbox(self.west_path)
        self.box = ShardedInbox(
            self.dir_path,
            {'east': self.east_path, 'west': self.west_path})

    def tearDown(self):
        self.box.close()
        self.temp.cleanup()

    def reopen(self, **kwargs):
        self.box.close()
        self.box = ShardedInbox(
            self.dir_path,
            {'east': self.east_path, 'west': self.west_path}, **kwargs)
        return self.box


class OrderedAcceptanceTests(OrderedShardTestBase):
    def test_full_migration_sequence_with_locks_and_retries(self):
        box = self.box
        # Two gates: the hook signals it parked, the test releases it.
        cut_reached = threading.Event()
        cut_release = threading.Event()

        def after_receipt(sender, event, shard):
            if event == 'cut':
                cut_reached.set()
                cut_release.wait(5)

        box._after_receipt = after_receipt

        box.set_owner('a', 'east')
        # The callback parks the accepting thread after east committed 'cut'
        # but before the catalog location is finalised.
        cut_done = threading.Event()
        statuses = {}

        def receive_cut():
            statuses['cut'] = box.accept('a', 'cut', b'cut-body')
            cut_done.set()

        worker = threading.Thread(target=receive_cut, daemon=True)
        worker.start()
        self.assertTrue(cut_reached.wait(2))

        # While parked, migrate the sender and keep receiving; b/free lands
        # independently on the healthy shard.
        box.set_owner('a', 'west')
        self.assertEqual(box.accept('a', 'next', b'next-body'), 201)
        box.set_owner('b', 'west')
        self.assertEqual(box.accept('b', 'free', b'free-body'), 201)
        box.set_owner('a', 'east')
        self.assertEqual(box.accept('a', 'back', b'back-body'), 201)

        # Let the parked receipt finish; its catalog row reconciles normally.
        cut_release.set()
        self.assertTrue(cut_done.wait(2))
        worker.join(2)
        self.assertEqual(statuses['cut'], 201)

        # Locking east blocks only senders whose head lives on east: b/free
        # still delivers while a cannot overtake its head 'cut'.
        lock = _ExclusiveLock(self.east_path)
        try:
            started = time.monotonic()
            self.assertIsNone(box.claim_ordered(('a',), now=100))
            self.assertLess(time.monotonic() - started, 2.0)
            token_b, row_b = box.claim_ordered(('b',), now=100)
            self.assertEqual(row_b, ('b', 'free', b'free-body'))
            self.assertIsNone(
                box.claim_ordered(('a', 'b'), now=100))
        finally:
            lock.release()
        self.assertEqual(box.ack_ordered(token_b, now=101), 'committed')

        # East unlocked: the ordered head is the pre-switch east receipt.
        token_cut, row_cut = box.claim_ordered(('a',), now=200)
        self.assertEqual(row_cut, ('a', 'cut', b'cut-body'))

        # Re-lock east and acknowledge 'cut' from another process handle:
        # acknowledgement never opens the original shard.
        lock = _ExclusiveLock(self.east_path)
        other = ShardedInbox(
            self.dir_path,
            {'east': self.east_path, 'west': self.west_path})
        try:
            self.assertEqual(other.ack_ordered(token_cut, now=201),
                             'committed')
            # west head 'next' is reachable while east stays locked.
            token_next, row_next = box.claim_ordered(('a',), now=202)
            self.assertEqual(row_next, ('a', 'next', b'next-body'))
            # The HTTP retry of 'cut' still needs its pinned east shard.
            self.assertEqual(box.accept('a', 'cut', b'cut-body'), 503)
        finally:
            lock.release()
            other.close()

        # After unlock the retry is arbitrated against the stored body.
        self.assertEqual(box.accept('a', 'cut', b'cut-body'), 200)
        self.assertEqual(box.accept('a', 'cut', b'different'), 409)

        self.assertEqual(box.ack_ordered(token_next, now=203), 'committed')
        token_back, row_back = box.claim_ordered(('a',), now=204)
        self.assertEqual(row_back, ('a', 'back', b'back-body'))
        self.assertEqual(box.ack_ordered(token_back, now=205), 'committed')
        self.assertIsNone(box.claim_ordered(('a', 'b'), now=206))

        # Legacy retries of an old ordered item keep the same HTTP semantics.
        self.assertEqual(box.accept('a', 'back', b'back-body'), 200)
        self.assertEqual(box.accept('a', 'back', b'other'), 409)
        self.assertEqual(box.accept('b', 'free', b'free-body'), 200)

    def test_paused_before_body_blocks_then_reopen_skips_empty_attempt(self):
        box = self.box
        pause_reached = threading.Event()
        pause_release = threading.Event()

        def before_receipt(sender, event, shard):
            if event == 'ghost':
                pause_reached.set()
                pause_release.wait(5)

        box._before_receipt = before_receipt
        box.set_owner('a', 'east')

        parked = threading.Event()

        def receive_ghost():
            # Held inside before_receipt: no shard write lock, no body.
            box.accept('a', 'ghost', b'ghost-body')
            parked.set()

        worker = threading.Thread(target=receive_ghost, daemon=True)
        worker.start()
        self.assertTrue(pause_reached.wait(2))

        # The original shard is fully readable, but tail must not overtake.
        box.set_owner('a', 'west')
        self.assertEqual(box.accept('a', 'tail', b'tail-body'), 201)
        east = Inbox(self.east_path)
        self.assertEqual(
            east.accept('probe', 'readable', b'yes'), 201)
        self.assertIsNone(box.claim_ordered(('a',), now=10))

        # Simulate a hard termination while parked: the running process can
        # no longer update this attempt's liveness row.  Point the ghost at a
        # deregistered (and therefore provably ended) instance instead of
        # deleting the live process's own heartbeat row.
        with box._directory_transaction() as db:
            db.execute(
                "UPDATE identity_locations SET instance_id = 'ins-dead' "
                "WHERE event = 'ghost'")
        # A missing heartbeat row proves the attempt ended immediately.
        time.sleep(0.1)

        # Even with a dead instance, claim must not deliver tail: the ghost
        # row has to be reconciled first, and only after it is proven empty.
        token_tail, row = box.claim_ordered(('a',), now=11)
        self.assertEqual(row, ('a', 'tail', b'tail-body'))
        self.assertEqual(box.ack_ordered(token_tail, now=12), 'committed')
        self.assertIsNone(box.claim_ordered(('a',), now=13))

        # Reopening starts a fresh liveness identity; the parked worker can
        # then be unblocked without reviving the skipped identity.
        reopened = self.reopen()
        pause_release.set()
        worker.join(2)
        # The ghost retry now follows the current owner and is received 201.
        self.assertEqual(reopened.accept('a', 'ghost', b'ghost-body'), 201)
        ghost_claim = reopened.claim_ordered(('a',), now=14)
        self.assertEqual(ghost_claim[1], ('a', 'ghost', b'ghost-body'))
        self.assertEqual(
            reopened.ack_ordered(ghost_claim[0], now=15), 'committed')


class OrderedMechanicsTests(OrderedShardTestBase):
    def test_lease_lifecycle_ttl_and_reclaim_same_head(self):
        box = self.box
        box.set_owner('a', 'east')
        box.accept('a', 'e1', b'1')
        box.accept('a', 'e2', b'2')

        token, row = box.claim_ordered(('a',), now=100, ttl=30)
        self.assertEqual(row, ('a', 'e1', b'1'))
        # One in-flight event per sender; argument order cannot bypass it.
        self.assertIsNone(box.claim_ordered(('a',), now=101))
        # Credentials cross processes and are never reused.
        other = ShardedInbox(
            self.dir_path,
            {'east': self.east_path, 'west': self.west_path})
        try:
            self.assertEqual(other.claim_ordered(('a',), now=101), None)
            self.assertEqual(other.ack_ordered('ord-nope', now=101), 'stale')
        finally:
            other.close()

        # Expired tokens are stale; the same head becomes reclaimable with a
        # fresh credential.
        self.assertEqual(box.ack_ordered(token, now=130), 'stale')
        token2, row2 = box.claim_ordered(('a',), now=130)
        self.assertNotEqual(token, token2)
        self.assertEqual(row2, ('a', 'e1', b'1'))
        self.assertEqual(box.ack_ordered(token2, now=131), 'committed')
        # Ended lease stays stale even inside its old TTL window.
        self.assertEqual(box.ack_ordered(token2, now=132), 'stale')

        token3, row3 = box.claim_ordered(('a',), now=133)
        self.assertEqual(row3, ('a', 'e2', b'2'))
        self.assertEqual(box.ack_ordered(token3, now=134), 'committed')
        self.assertIsNone(box.claim_ordered(('a',), now=135))

    def test_sender_argument_order_and_healthy_skip(self):
        box = self.box
        box.set_owner('a', 'east')
        box.set_owner('b', 'west')
        box.accept('a', 'a1', b'a')
        box.accept('b', 'b1', b'b')

        lock = _ExclusiveLock(self.east_path)
        try:
            # a is blocked; the call still reaches b within the budget.
            token, row = box.claim_ordered(('a', 'b'), now=0)
            self.assertEqual(row, ('b', 'b1', b'b'))
            box.ack_ordered(token, now=1)
        finally:
            lock.release()
        token, row = box.claim_ordered(('b', 'a'), now=2)
        self.assertEqual(row, ('a', 'a1', b'a'))

    def test_reopen_preserves_progress_and_tokens(self):
        box = self.box
        box.set_owner('a', 'west')
        box.accept('a', 'e1', b'1')
        token, row = box.claim_ordered(('a',), now=50)
        reopened = self.reopen()
        # A live lease survives reopen and remains the single in-flight item.
        self.assertIsNone(reopened.claim_ordered(('a',), now=51))
        self.assertEqual(reopened.ack_ordered(token, now=52), 'committed')
        self.assertIsNone(reopened.claim_ordered(('a',), now=53))

    def test_legacy_identities_never_enter_ordered_queue(self):
        # Build an old-style catalog row without ordered bookkeeping.
        with self.box._directory_transaction() as db:
            db.execute(
                "INSERT INTO owners(sender, shard, updated_at) "
                "VALUES ('a', 'east', 1.0)")
            db.execute(
                "INSERT INTO identity_locations("
                "sender, event, shard, phase, attempt, created_at, updated_at) "
                "VALUES ('a', 'legacy', 'east', 'located', 'att-x', 1.0, 1.0)")
        Inbox(self.east_path).accept('a', 'legacy', b'old')
        # A post-upgrade identity is the only ordered queue entry.
        self.assertEqual(self.box.accept('a', 'fresh', b'new'), 201)
        token, row = self.box.claim_ordered(('a',), now=0)
        self.assertEqual(row, ('a', 'fresh', b'new'))
        self.box.ack_ordered(token, now=1)
        self.assertIsNone(self.box.claim_ordered(('a',), now=2))

    def test_directory_stores_no_bodies(self):
        box = self.box
        box.set_owner('a', 'east')
        box.accept('a', 'e', b'secret-body-bytes')
        raw = Path(self.dir_path).read_bytes()
        self.assertNotIn(b'secret-body-bytes', raw)

    def test_validation_errors(self):
        box = self.box
        for bad_senders in ('a', [], ('a', 'a'), (1,), ()):
            with self.subTest(bad_senders=bad_senders):
                with self.assertRaises(ValueError):
                    box.claim_ordered(bad_senders, now=0)
        with self.assertRaises(ValueError):
            box.claim_ordered(('a',), now=-1)
        with self.assertRaises(ValueError):
            box.claim_ordered(('a',), now=0, ttl=0)
        with self.assertRaises(ValueError):
            box.claim_ordered(('a',), now=0, ttl=301)
        with self.assertRaises(ValueError):
            box.claim_ordered(('a',), now=True)
        with self.assertRaises(ValueError):
            box.ack_ordered(123, now=0)
        # An empty token is simply an unknown credential, not a type error.
        self.assertEqual(box.ack_ordered('', now=0), 'stale')
        with self.assertRaises(ValueError):
            box.ack_ordered('ord-x', now=2 ** 63)

    def test_claim_does_not_change_legacy_workflow_state(self):
        box = self.box
        box.set_owner('a', 'east')
        box.accept('a', 'e1', b'1')
        shard = Inbox(self.east_path)
        # The shard's own claim/ack lease is entirely independent and works
        # even before anything is leased on the ordered side.
        token, rows = shard.claim(('a',), 100, now=0)
        self.assertEqual([r[1] for r in rows], ['e1'])
        self.assertEqual(shard.ack(token, {'a': 1}, now=1), 'committed')
        # Ordered head remains deliverable after the shard-side commit.
        token_o, row = box.claim_ordered(('a',), now=2)
        self.assertEqual(row, ('a', 'e1', b'1'))
        self.assertEqual(box.ack_ordered(token_o, now=3), 'committed')
        # An ordered lease does not block a fresh shard-side lease either.
        box.accept('a', 'e2', b'2')
        token_o2, _ = box.claim_ordered(('a',), now=4)
        token2, rows2 = shard.claim(('a',), 100, now=4)
        self.assertEqual([r[1] for r in rows2], ['e2'])
        self.assertEqual(shard.ack(token2, {'a': 1}, now=5), 'committed')
        self.assertEqual(box.ack_ordered(token_o2, now=6), 'committed')

    def test_identity_quota_caps_new_identities(self):
        import ingress
        previous = ingress.ORDERED_IDENTITIES_MAX
        ingress.ORDERED_IDENTITIES_MAX = 3
        try:
            box = ShardedInbox(
                str(Path(self.temp.name) / 'quota.db'),
                {'east': self.east_path, 'west': self.west_path})
            box.set_owner('a', 'east')
            for i in range(3):
                self.assertEqual(box.accept('a', f'e{i}', b'x'), 201)
            self.assertEqual(box.accept('a', 'overflow', b'x'), 503)
            box.close()
        finally:
            ingress.ORDERED_IDENTITIES_MAX = previous

    def test_before_receipt_runs_without_holding_write_locks(self):
        box = self.box
        observed = []

        def before_receipt(sender, event, shard):
            observed.append((sender, event, shard))
            # While parked, both the catalog and the target shard accept
            # writes from other connections, proving no write lock is held.
            other = ShardedInbox(
                self.dir_path,
                {'east': self.east_path, 'west': self.west_path})
            try:
                other.set_owner('b', 'west')
                self.assertEqual(other.accept('b', 'parallel', b'p'), 201)
            finally:
                other.close()

        box._before_receipt = before_receipt
        box.set_owner('a', 'east')
        self.assertEqual(box.accept('a', 'first', b'f'), 201)
        self.assertEqual(observed, [('a', 'first', 'east')])

    def test_unfinished_receipt_with_committed_body_is_deliverable_while_alive(self):
        # A receipt paused inside after_receipt has its body committed in the
        # shard while the catalog row is still 'claim' and the process stays
        # alive. The head must enter the ordered queue from the durable body;
        # a later-stage event must not overtake it.
        box = self.box
        reached = threading.Event()
        release = threading.Event()

        def hook(s, e, sh):
            reached.set()
            release.wait(5)

        box._after_receipt = hook
        box.set_owner('a', 'east')
        done = threading.Event()
        thread = threading.Thread(
            target=lambda: (box.accept('a', 'cut', b'c'), done.set()),
            daemon=True)
        thread.start()
        self.assertTrue(reached.wait(2))

        box.set_owner('a', 'west')
        self.assertEqual(box.accept('a', 'later', b'l'), 201)

        token, row = box.claim_ordered(('a',), now=0)
        self.assertEqual(row, ('a', 'cut', b'c'))
        # While cut is in flight, the west-side later event cannot overtake.
        self.assertIsNone(box.claim_ordered(('a',), now=1))
        self.assertEqual(box.ack_ordered(token, now=2), 'committed')
        token2, row2 = box.claim_ordered(('a',), now=3)
        self.assertEqual(row2, ('a', 'later', b'l'))
        self.assertEqual(box.ack_ordered(token2, now=4), 'committed')

        release.set()
        thread.join(2)
        self.assertTrue(done.wait(2))
        # The parked worker's finalisation observes the already located row;
        # retries keep ordinary duplicate semantics.
        self.assertEqual(box.accept('a', 'cut', b'c'), 200)

    def test_stale_heartbeat_proves_attempt_ended_and_frees_queue(self):
        # A 'claim' row with no body: an alive-looking instance blocks the
        # queue; once its heartbeat is older than the stale threshold the
        # attempt counts as ended and the empty identity is skipped.
        box = self.box
        box.set_owner('a', 'east')
        box.accept('a', 'first', b'f')
        with box._directory_transaction() as db:
            db.execute(
                "INSERT INTO identity_locations("
                "sender, event, shard, phase, attempt, created_at, updated_at, "
                "seq, instance_id, ordered_state) VALUES "
                "('a', 'stuck', 'east', 'claim', 'att-stuck', 1.0, 1.0, "
                "2, 'ins-stuck', 'queued')")
            db.execute(
                'INSERT INTO order_instances(instance_id, heartbeat) '
                "VALUES ('ins-stuck', ?)", (time.time(),))
        # First is the head anyway; ack it so 'stuck' becomes the head.
        token, row = box.claim_ordered(('a',), now=0)
        self.assertEqual(row, ('a', 'first', b'f'))
        box.ack_ordered(token, now=1)
        # The stuck attempt looks alive, and east has no body for it: block.
        self.assertIsNone(box.claim_ordered(('a',), now=2))

        with box._directory_transaction() as db:
            db.execute(
                'UPDATE order_instances SET heartbeat = ? '
                "WHERE instance_id = 'ins-stuck'",
                (time.time() - INSTANCE_STALE_SECONDS - 1,))
        # Now the ended, body-less attempt is skipped; the queue drains.
        self.assertIsNone(box.claim_ordered(('a',), now=3))

        # The retry follows the current owner (west).
        box.set_owner('a', 'west')
        self.assertEqual(box.accept('a', 'stuck', b'recovered'), 201)
        token2, row2 = box.claim_ordered(('a',), now=4)
        self.assertEqual(row2, ('a', 'stuck', b'recovered'))
        box.ack_ordered(token2, now=5)

    def test_old_catalog_upgrades_on_reopen(self):
        # Build a catalog with the pre-upgrade schema (no ordered tables or
        # columns), then reopen it with the new implementation.
        old_dir = str(Path(self.temp.name) / 'old-catalog.db')
        conn = sqlite3.connect(old_dir)
        conn.executescript(
            """
            CREATE TABLE shard_map (
                name TEXT PRIMARY KEY, path TEXT NOT NULL,
                pos INTEGER NOT NULL UNIQUE);
            CREATE TABLE shard_meta (
                key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE owners (
                sender TEXT PRIMARY KEY, shard TEXT NOT NULL,
                updated_at REAL NOT NULL);
            CREATE TABLE identity_locations (
                sender TEXT NOT NULL, event TEXT NOT NULL,
                shard TEXT NOT NULL,
                phase TEXT NOT NULL CHECK(phase IN ('claim','located')),
                attempt TEXT NOT NULL, created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY(sender, event));
            """)
        conn.execute(
            "INSERT INTO owners VALUES ('a', 'east', 1.0)")
        conn.execute(
            "INSERT INTO identity_locations VALUES "
            "('a', 'old', 'east', 'located', 'att-1', 1.0, 1.0)")
        conn.commit()
        conn.close()
        Inbox(self.east_path).accept('a', 'old', b'legacy-body')

        upgraded = ShardedInbox(
            old_dir,
            {'east': self.east_path, 'west': self.west_path})
        try:
            # The legacy row has no sequence position and never blocks or
            # enters the ordered queue.
            self.assertIsNone(upgraded.claim_ordered(('a',), now=0))
            # New receipts get ordered progress immediately.
            self.assertEqual(upgraded.accept('a', 'new', b'n'), 201)
            token, row = upgraded.claim_ordered(('a',), now=1)
            self.assertEqual(row, ('a', 'new', b'n'))
            self.assertEqual(upgraded.ack_ordered(token, now=2), 'committed')
        finally:
            upgraded.close()

    def test_concurrent_claims_keep_one_in_flight_per_sender(self):
        # Independent handles stand in for separate processes sharing the
        # same catalog and shard files.
        handles = [
            ShardedInbox(
                self.dir_path,
                {'east': self.east_path, 'west': self.west_path})
            for _ in range(4)]
        try:
            handles[0].set_owner('a', 'east')
            handles[0].set_owner('b', 'west')
            for i in range(20):
                handles[0].accept('a', f'a{i:02d}', f'{i}'.encode())
            for i in range(15):
                handles[0].accept('b', f'b{i:02d}', f'{i}'.encode())

            delivered = {'a': [], 'b': []}
            lock = threading.Lock()

            def worker(handle_index):
                # One fixed logical instant plus a long TTL keeps every lease
                # unexpired for the whole run, so the queue hands each
                # identity out exactly once.  Expiry-driven redelivery is
                # covered by the dedicated TTL lifecycle test.
                handle = handles[handle_index]
                rounds = 0
                while rounds < 200:
                    rounds += 1
                    claimed = handle.claim_ordered(
                        ('a', 'b'), now=1_000, ttl=300)
                    if claimed is None:
                        time.sleep(0.001)
                        continue
                    token, (sender, event, body) = claimed
                    with lock:
                        # An active lease is unique per sender, so no other
                        # process can lease this head until acknowledgement.
                        self.assertNotIn(event, delivered[sender])
                        delivered[sender].append(event)
                    self.assertEqual(
                        handle.ack_ordered(token, now=1_001),
                        'committed')
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(worker, range(4)))

            self.assertEqual(len(delivered['a']), 20)
            self.assertEqual(len(delivered['b']), 15)
            self.assertEqual(delivered['a'], [f'a{i:02d}' for i in range(20)])
            self.assertEqual(delivered['b'], [f'b{i:02d}' for i in range(15)])
            for handle in handles:
                self.assertIsNone(handle.claim_ordered(('a', 'b'), now=1_002))
        finally:
            for handle in handles:
                handle.close()

    def test_interrupted_claim_with_committed_body_stays_queued(self):
        # Simulate a process killed inside after_receipt: shard body durable,
        # catalog row still 'claim', instance deregistered.
        box = self.box
        reached = threading.Event()
        release = threading.Event()

        def hook(s, e, sh):
            reached.set()
            release.wait(5)

        box._after_receipt = hook
        box.set_owner('a', 'east')
        done = threading.Event()

        def worker():
            box.accept('a', 'cut', b'c')
            done.set()

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        self.assertTrue(reached.wait(2))
        with box._directory_transaction() as db:
            db.execute(
                "UPDATE identity_locations SET instance_id = 'ins-dead' "
                "WHERE event = 'cut'")
        time.sleep(0.1)
        release.set()
        thread.join(2)

        # The body exists, so the head is reconciled and delivered rather
        # than skipped.
        token, row = box.claim_ordered(('a',), now=0)
        self.assertEqual(row, ('a', 'cut', b'c'))
        self.assertEqual(box.ack_ordered(token, now=1), 'committed')


if __name__ == '__main__':
    unittest.main()
