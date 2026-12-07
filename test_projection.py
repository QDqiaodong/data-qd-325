"""Contract tests for multi-part grouped projections.

Covers ``ingress.Projection``: strict part validation, out-of-order group
assembly, invalid/conflict/applied outcomes, out-of-order publishability,
durable takeover before acknowledgement, crash recovery through
``after_publish`` and single-pump locking.
"""
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ingress import Inbox, Projection, ProjectionBusy


SENDER = 'pub'
SUB = 'proj'
GEN = 1


def part(group, index, count, key, expect, value):
    return json.dumps(
        {'group': group, 'index': index, 'count': count, 'key': key,
         'expect': expect, 'value': value},
        separators=(',', ':')).encode('utf-8')


def event_id(group, index):
    return f'{group}-p{index:04d}'


class ProjectionTestBase(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        base = Path(self.temp.name)
        self.inbox_path = base / 'inbox.db'
        self.proj_path = base / 'proj.db'
        self.inbox = Inbox(self.inbox_path)
        self.inbox.replace_routes({SUB: (GEN, ((SENDER, ''),))})

    def tearDown(self):
        self.temp.cleanup()

    def deliver(self, group, index, count, key, expect, value,
                event=None, body=None):
        self.inbox.accept(
            SENDER, event or event_id(group, index),
            body if body is not None else part(group, index, count, key, expect, value))

    def open(self, **kwargs):
        return Projection(self.inbox_path, self.proj_path, SUB, GEN, **kwargs)


class PartValidationTests(ProjectionTestBase):
    def test_malformed_bodies_are_swallowed_and_acknowledged(self):
        good_event = 'evt-good'
        bad_variants = [
            b'not json at all',
            b'{"group":"g","index":0,"count":1,"key":"k",'
            b'"expect":0,"value":"v","extra":1}',
            b'{"group":"g","index":0,"count":1,"key":"k","expect":0}',
            b'[1,2,3,4,5,6]',
            json.dumps({'group': 'g', 'index': True, 'count': 1,
                        'key': 'k', 'expect': 0, 'value': 'v'}).encode(),
            json.dumps({'group': 'g', 'index': 0, 'count': 1,
                        'key': 'k', 'expect': False, 'value': 'v'}).encode(),
            json.dumps({'group': 'g', 'index': 0, 'count': 0,
                        'key': 'k', 'expect': 0, 'value': 'v'}).encode(),
            json.dumps({'group': 'g', 'index': 1, 'count': 1,
                        'key': 'k', 'expect': 0, 'value': 'v'}).encode(),
            json.dumps({'group': 'g', 'index': 0, 'count': 2049,
                        'key': 'k', 'expect': 0, 'value': 'v'}).encode(),
            json.dumps({'group': 'g', 'index': 0, 'count': 1,
                        'key': 'k', 'expect': 2 ** 31 - 1,
                        'value': 'v'}).encode(),
            json.dumps({'group': 'bad/name', 'index': 0, 'count': 1,
                        'key': 'k', 'expect': 0, 'value': 'v'}).encode(),
            json.dumps({'group': 'g', 'index': 0, 'count': 1,
                        'key': 'k', 'expect': 0, 'value': 7}).encode(),
            json.dumps({'group': 'g', 'index': 0, 'count': 1.0,
                        'key': 'k', 'expect': 0, 'value': 'v'}).encode(),
            # A raw JSON object with a duplicated key (a dict literal would
            # collapse the duplicate before encoding).
            b'{"group":"g","index":0,"count":1,"key":"k",'
            b'"expect":0,"value":"v","group":"g2"}',
        ]
        for i, bad in enumerate(bad_variants):
            self.inbox.accept(SENDER, f'evt-bad-{i:02d}', bad)
        # One well-formed single-part group follows the malformed stream.
        self.deliver('g', 0, 1, 'k', 0, 'v', event=good_event)

        projection = self.open()
        self.assertEqual(projection.pump(), len(bad_variants) + 1)
        # The malformed deliveries changed no group or key, but the valid
        # group still settled and the whole stream is confirmed.
        self.assertEqual(projection.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(projection.get('k'), (1, 'v'))
        self.assertIsNone(self.inbox.pull_delivery(SUB, GEN))

    def test_utf8_rejections(self):
        self.inbox.accept(SENDER, 'e1', b'\xff\xfe not utf8')
        projection = self.open()
        self.assertEqual(projection.pump(), 1)
        self.assertIsNone(projection.outcome(SENDER, 'g'))
        self.assertIsNone(self.inbox.pull_delivery(SUB, GEN))


class GroupAssemblyTests(ProjectionTestBase):
    def test_out_of_order_parts_apply_atomically(self):
        # Three parts, delivered shuffled across batches with another group
        # mixed into the same 32-row delivery windows.
        for index in (2, 0, 1):
            self.deliver('g', index, 3, f'k{index}', 0, f'v{index}')
        self.deliver('h', 0, 1, 'solo', 0, 'solo-v')
        projection = self.open()
        projection.pump()
        for index in range(3):
            self.assertEqual(projection.get(f'k{index}'), (1, f'v{index}'))
        self.assertEqual(projection.get('solo'), (1, 'solo-v'))
        self.assertEqual(projection.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(projection.outcome(SENDER, 'h'), 'applied')

    def test_identical_duplicate_part_counts_once(self):
        self.deliver('g', 0, 2, 'a', 0, 'x')
        self.deliver('g', 1, 2, 'b', 0, 'y')
        # Byte-identical retry of part 0 under a new event identity.
        self.inbox.accept(SENDER, 'g-p0000-retry', part('g', 0, 2, 'a', 0, 'x'))
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(projection.get('a'), (1, 'x'))
        self.assertEqual(projection.get('b'), (1, 'y'))

    def test_same_index_different_content_is_invalid(self):
        self.deliver('g', 0, 2, 'a', 0, 'x')
        self.deliver('g', 1, 2, 'b', 0, 'y')
        self.inbox.accept(SENDER, 'g-p0000-other',
                          part('g', 0, 2, 'a', 0, 'different'))
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'invalid')
        self.assertIsNone(projection.get('a'))
        self.assertIsNone(projection.get('b'))

    def test_duplicate_key_across_indices_is_invalid(self):
        self.deliver('g', 0, 2, 'shared', 0, 'x')
        self.deliver('g', 1, 2, 'shared', 0, 'y')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'invalid')
        self.assertIsNone(projection.get('shared'))

    def test_count_mismatch_is_invalid(self):
        self.deliver('g', 0, 2, 'a', 0, 'x')
        # A later part claims a different count for the same open group.
        self.inbox.accept(SENDER, 'g-p0001',
                          part('g', 1, 3, 'b', 0, 'y'))
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'invalid')

    def test_terminal_group_never_reopens(self):
        self.deliver('g', 0, 1, 'a', 0, 'x')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'applied')
        # A late, conflicting part cannot reopen or invalidate the group.
        self.inbox.accept(SENDER, 'late', part('g', 0, 1, 'a', 9, 'z'))
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(projection.get('a'), (1, 'x'))

    def test_group_identity_includes_sender(self):
        self.inbox.replace_routes({SUB: (GEN, (('s1', ''), ('s2', ''),))})
        for sender in ('s1', 's2'):
            self.inbox.accept(sender, 'e',
                              part('g', 0, 1, f'k-{sender}', 0, sender))
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome('s1', 'g'), 'applied')
        self.assertEqual(projection.outcome('s2', 'g'), 'applied')
        # Same group name under different senders are independent groups.
        self.assertEqual(projection.get('k-s1'), (1, 's1'))
        self.assertEqual(projection.get('k-s2'), (1, 's2'))


class SettlementTests(ProjectionTestBase):
    def test_conflict_writes_nothing_even_for_matching_keys(self):
        self.deliver('base', 0, 1, 'shared', 0, 'seed')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.get('shared'), (1, 'seed'))
        # Group g expects version 0 of shared (stale) but a fresh key ok.
        self.deliver('g', 0, 2, 'shared', 0, 'stale')
        self.deliver('g', 1, 2, 'ok', 0, 'fine')
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'conflict')
        self.assertEqual(projection.get('shared'), (1, 'seed'))
        self.assertIsNone(projection.get('ok'))

    def test_missing_key_counts_as_version_zero(self):
        self.deliver('g', 0, 1, 'brand-new', 0, 'v')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.get('brand-new'), (1, 'v'))

    def test_completed_group_publishes_ahead_of_blocked_group(self):
        # Group blocked arrives first but never completes in this pump;
        # group ready completes and must still publish.
        self.deliver('blocked', 0, 2, 'b0', 0, 'x')
        for index in range(2):
            self.deliver('ready', index, 2, f'r{index}', 0, 'v')
        projection = self.open()
        projection.pump()
        self.assertIsNone(projection.outcome(SENDER, 'blocked'))
        self.assertEqual(projection.outcome(SENDER, 'ready'), 'applied')
        # The missing part later completes and publishes the blocked group.
        self.deliver('blocked', 1, 2, 'b1', 0, 'y')
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'blocked'), 'applied')

    def test_pump_returns_with_no_deliveries_and_with_missing_parts(self):
        projection = self.open()
        self.assertEqual(projection.pump(), 0)
        self.deliver('g', 0, 2, 'a', 0, 'x')
        self.assertEqual(projection.pump(), 1)  # incomplete group, still returns
        self.assertIsNone(projection.outcome(SENDER, 'g'))

    def test_versions_advance_through_sequential_groups(self):
        for version in range(5):
            self.deliver(f'g{version}', 0, 1, 'k', version, f'v{version}')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.get('k'), (5, 'v4'))


class CallbackAndRecoveryTests(ProjectionTestBase):
    def test_after_publish_runs_once_per_terminal_group(self):
        calls = []
        self.deliver('g', 0, 2, 'a', 0, 'x')
        self.deliver('g', 1, 2, 'b', 0, 'y')
        self.deliver('h', 0, 1, 'c', 0, 'z')
        projection = self.open(after_publish=lambda s, g, r: calls.append((s, g, r)))
        projection.pump()
        self.assertEqual(calls, [(SENDER, 'g', 'applied'),
                                 (SENDER, 'h', 'applied')])
        # Re-pumping must not re-fire callbacks or re-apply groups.
        projection.pump()
        self.assertEqual(len(calls), 2)
        self.assertEqual(projection.get('a'), (1, 'x'))

    def test_reopen_requires_original_arguments(self):
        self.open()
        with self.assertRaises(ValueError):
            Projection(self.inbox_path, self.proj_path, 'other', GEN)
        with self.assertRaises(ValueError):
            Projection(self.inbox_path, self.proj_path, SUB, GEN + 1)
        # Same arguments reopen cleanly.
        Projection(self.inbox_path, self.proj_path, SUB, GEN)

    def test_crash_inside_callback_is_idempotent_on_resume(self):
        marker = Path(self.temp.name) / 'killed'

        class KillNow(Exception):
            pass

        def callback(sender, group, result):
            marker.write_text(f'{group}:{result}')
            raise KillNow()

        self.deliver('g', 0, 1, 'a', 0, 'x')
        projection = self.open(after_publish=callback)
        with self.assertRaises(KillNow):
            projection.pump()
        self.assertEqual(marker.read_text(), 'g:applied')
        # The outcome is durable; the triggering delivery is not yet
        # confirmed, so the source still holds the batch open.
        reopened = Inbox(self.inbox_path)
        self.assertIsNotNone(reopened.pull_delivery(SUB, GEN))
        resumed = self.open()  # no callback this time
        self.assertEqual(resumed.pump(), 1)
        self.assertEqual(resumed.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(resumed.get('a'), (1, 'x'))
        self.assertIsNone(Inbox(self.inbox_path).pull_delivery(SUB, GEN))
        # A second resume finds nothing left and re-applies nothing.
        self.assertEqual(resumed.pump(), 0)
        self.assertEqual(resumed.get('a'), (1, 'x'))

    def test_concurrent_pump_is_rejected_then_allowed(self):
        import fcntl
        self.deliver('g', 0, 1, 'a', 0, 'x')
        projection = self.open()
        lock_file = open(str(self.proj_path) + '.pump.lock', 'a+')
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with self.assertRaises(ProjectionBusy):
                projection.pump()
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        self.assertEqual(projection.pump(), 1)
        self.assertEqual(projection.get('a'), (1, 'x'))


class CrossBatchAndReplayTests(ProjectionTestBase):
    def test_group_completing_in_a_later_batch_uses_fresh_versions(self):
        # Part 0 arrives and is pumped while the group is still incomplete.
        self.deliver('g', 0, 2, 'shared', 0, 'g0')
        projection = self.open()
        self.assertEqual(projection.pump(), 1)
        self.assertIsNone(projection.outcome(SENDER, 'g'))
        # An unrelated single-part group advances shared to version 1.
        self.deliver('other', 0, 1, 'shared', 0, 'seed')
        projection.pump()
        self.assertEqual(projection.get('shared'), (1, 'seed'))
        # g's second part completes it; g still expects version 0, so the
        # fully assembled group must conflict and write nothing.
        self.deliver('g', 1, 2, 'solo', 0, 'g1')
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'conflict')
        self.assertEqual(projection.get('shared'), (1, 'seed'))
        self.assertIsNone(projection.get('solo'))

    def test_conflicting_part_after_crash_cannot_reopen_settled_group(self):
        marker = Path(self.temp.name) / 'killed'

        class KillNow(Exception):
            pass

        # Group g completes in one batch alongside a duplicate that arrives
        # later; kill inside the callback before source confirmation.
        self.deliver('g', 0, 1, 'a', 0, 'x')
        projection = self.open(after_publish=lambda *a: (_ for _ in ()).throw(KillNow()))
        with self.assertRaises(KillNow):
            projection.pump()
        # The conflicting late part is already assigned but was not part of
        # the killed batch; after reopen it must be ignored (g stays applied).
        self.inbox.accept(SENDER, 'late-conflict',
                          part('g', 0, 1, 'a', 0, 'tampered'))
        resumed = self.open()
        resumed.pump()
        self.assertEqual(resumed.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(resumed.get('a'), (1, 'x'))

    def test_invalid_group_parts_split_across_batches(self):
        # First batch: part 0 of a two-part group.
        self.deliver('g', 0, 2, 'a', 0, 'x')
        projection = self.open()
        projection.pump()
        # Second batch: a different part claiming another count terminates
        # the previously open group as invalid.
        self.inbox.accept(SENDER, 'g-p0001',
                          part('g', 1, 3, 'b', 0, 'y'))
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'invalid')
        self.assertIsNone(projection.get('a'))
        self.assertIsNone(projection.get('b'))

    def test_large_group_streaming_parts_stay_bounded(self):
        # 1280 distinct parts (small values here; the 60 KiB memory bound is
        # covered separately in the acceptance suite) apply atomically.
        count = 1280
        for index in range(count):
            self.deliver('g', index, count, f'k{index:04d}', 0, 'v')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'applied')
        self.assertEqual(projection.get('k0000'), (1, 'v'))
        self.assertEqual(projection.get('k1279'), (1, 'v'))

    def test_reader_process_sees_durable_state_while_pump_idle(self):
        import subprocess
        self.deliver('g', 0, 1, 'a', 0, 'x')
        projection = self.open()
        projection.pump()
        # A separate, short-lived process reads the projection database.
        code = (
            'import sys; sys.path.insert(0, %r); '
            'from ingress import Projection; '
            'p = Projection(%r, %r, %r, %d); '
            'print(p.get(%r), p.outcome(%r, %r))'
        ) % (str(Path(__file__).resolve().parent), str(self.inbox_path),
             str(self.proj_path), SUB, GEN, 'a', SENDER, 'g')
        run = subprocess.run([__import__('sys').executable, '-I', '-c', code],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("(1, 'x')", run.stdout)
        self.assertIn('applied', run.stdout)

    def test_pump_requires_an_existing_subscription_pair(self):
        other = Projection(self.inbox_path,
                           Path(self.temp.name) / 'other.db',
                           'ghost', GEN)
        with self.assertRaises(ValueError):
            other.pump()

    def test_fully_assembled_group_conflicts_and_keeps_unique_keys_unwritten(self):
        # b wins shared at version 1 first; then g fully assembles with a
        # stale shared expectation of 0, so g conflicts wholesale.
        self.deliver('b', 0, 1, 'shared', 0, 'from-b')
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.get('shared'), (1, 'from-b'))
        for index in range(3):
            if index == 2:
                self.deliver('g', index, 3, 'shared', 0, 'from-g')
            else:
                self.deliver('g', index, 3, f'unique-{index}', 0, f'v{index}')
        projection.pump()
        self.assertEqual(projection.outcome(SENDER, 'g'), 'conflict')
        self.assertIsNone(projection.get('unique-0'))
        self.assertIsNone(projection.get('unique-1'))
        self.assertEqual(projection.get('shared'), (1, 'from-b'))

    def test_value_may_contain_unicode_and_large_text(self):
        big = '中文' * 1000
        self.deliver('g', 0, 1, 'k', 0, big)
        projection = self.open()
        projection.pump()
        self.assertEqual(projection.get('k'), (1, big))


if __name__ == '__main__':
    unittest.main()
