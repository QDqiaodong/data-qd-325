"""Contract tests for subscriber fanout and per-generation delivery batches."""
import base64
import hashlib
import io
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ingress import Inbox


def make_archive(events):
    lines = [b'["webhook-inbox",1]']
    digest = hashlib.sha256()
    for sender, event, body, state in events:
        line = json.dumps(
            [sender, event, base64.b64encode(body).decode(), state],
            separators=(',', ':')).encode()
        digest.update(line + b'\n')
        lines.append(line)
    lines.append(json.dumps(
        ['end', len(events), digest.hexdigest()],
        separators=(',', ':')).encode())
    return b'\n'.join(lines) + b'\n'


class RouteValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'inbox.db'
        self.inbox = Inbox(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_active_limit_512(self):
        with self.assertRaises(ValueError):
            self.inbox.replace_routes(
                {f's{i:03d}': (1, (('s', ''),)) for i in range(513)})
        self.inbox.replace_routes(
            {f's{i:03d}': (1, (('s', ''),)) for i in range(512)})

    def test_cumulative_pair_limit_2048(self):
        with tempfile.TemporaryDirectory() as temp:
            cap = Inbox(Path(temp) / 'cap.db')
            for batch in range(4):
                cap.replace_routes({
                    f'c{i:04d}': (1, (('s', ''),))
                    for i in range(batch * 512, (batch + 1) * 512)})
            with self.assertRaises(ValueError):
                cap.replace_routes({'c2048': (1, (('s', ''),))})

    def test_valid_and_empty_tables(self):
        self.inbox.replace_routes({})  # empty table stops fanout
        self.inbox.accept('s', 'e1', b'x')
        self.assertIsNone(self.inbox.pull_delivery('a', 1))
        self.inbox.replace_routes({'a': (1, (('s', ''),))})
        self.inbox.accept('s', 'e2', b'y')
        self.assertEqual(self.inbox.pull_delivery('a', 1)[1],
                         (('s', 'e2', b'y'),))

    def test_validation_failures_keep_old_table(self):
        self.inbox.replace_routes({'a': (1, (('s', 'pre'),))})
        self.inbox.accept('s', 'pre-one', b'1')
        before = self.inbox.pull_delivery('a', 1)
        bad_routes = [
            'nope',
            {},  # empty is valid, removed from bad list below
            {'a': (0, (('s', ''),))},
            {'a': (2 ** 31, (('s', ''),))},
            {'a': (True, (('s', ''),))},
            {'a': (-1, (('s', ''),))},
            {'a': (1, ())},
            {'a': (1, (('s', ''),) * 5)},
            {'a': (1, [('s', '')])},
            {'a': (1, (('bad name', ''),))},
            {'a': (1, (('s', 'bad/prefix'),))},
            {'a': (1, (('s', 9),))},
            {1: (1, (('s', ''),))},
            {'a': (1, ('s', ''))},
        ]
        bad_routes.pop(1)  # the empty dict is legal
        for bad in bad_routes:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.inbox.replace_routes(bad)
        # Original table and its open batch survive every rejected replace.
        self.assertEqual(self.inbox.pull_delivery('a', 1), before)
        self.assertEqual(before[1], (('s', 'pre-one', b'1'),))

    def test_re_enable_same_pair_continues_progress(self):
        self.inbox.replace_routes({'a': (7, (('s', ''),))})
        for i in range(5):
            self.inbox.accept('s', f'e{i}', bytes([i]))
        tok, rows = self.inbox.pull_delivery('a', 7)
        self.assertEqual(len(rows), 5)
        self.inbox.finish_delivery('a', 7, tok, tuple(range(5)))
        # Remove the pair from the active table, then re-enable it.
        self.inbox.replace_routes({})
        self.inbox.replace_routes({'a': (7, (('s', ''),))})
        self.inbox.accept('s', 'e5', b'5')
        got = self.inbox.pull_delivery('a', 7)
        self.assertEqual(got[1], (('s', 'e5', b'5'),))


class FanoutMatchingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.inbox = Inbox(Path(self.temp.name) / 'inbox.db')

    def tearDown(self):
        self.temp.cleanup()

    def test_sender_exact_prefix_and_overlap_dedup(self):
        self.inbox.replace_routes({
            'a': (1, (('s1', 'z-'), ('s1', 'z-old'), ('s2', 'a'))),
            'b': (1, (('s1', ''),)),
        })
        self.assertEqual(self.inbox.accept('s1', 'z-old', b'z'), 201)
        self.assertEqual(self.inbox.accept('s1', 'z-new', b'zn'), 201)
        self.assertEqual(self.inbox.accept('s2', 'a-tail', b'a'), 201)
        self.assertEqual(self.inbox.accept('s3', 'z-old', b'other-sender'), 201)

        tok, rows = self.inbox.pull_delivery('a', 1)
        # Overlapping z- / z-old rules deliver z-old exactly once; the s2
        # rule matches a-tail; s3 event is excluded by exact sender.
        self.assertEqual([r[:2] for r in rows],
                         [('s1', 'z-old'), ('s1', 'z-new'), ('s2', 'a-tail')])
        self.assertTrue(tok)
        tok_b, rows_b = self.inbox.pull_delivery('b', 1)
        self.assertEqual([r[1] for r in rows_b], ['z-old', 'z-new'])

    def test_only_201_fans_out(self):
        self.inbox.replace_routes({'a': (1, (('s', ''),))})
        self.assertEqual(self.inbox.accept('s', 'e', b'body'), 201)
        self.assertEqual(self.inbox.accept('s', 'e', b'body'), 200)
        self.assertEqual(self.inbox.accept('s', 'e', b'other'), 409)
        tok, rows = self.inbox.pull_delivery('a', 1)
        self.assertEqual(rows, (('s', 'e', b'body'),))
        self.inbox.finish_delivery('a', 1, tok, (0,))
        self.assertIsNone(self.inbox.pull_delivery('a', 1))


class BatchLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'inbox.db'
        self.inbox = Inbox(self.path)
        self.inbox.replace_routes({'a': (1, (('s', ''),)),
                                   'audit': (1, (('s', ''),))})
        for i in range(70):
            self.inbox.accept('s', f'e{i:03d}', f'b{i}'.encode())

    def tearDown(self):
        self.temp.cleanup()

    def test_batch_window_32_and_stable_credential(self):
        got = self.inbox.pull_delivery('a', 1)
        tok, rows = got
        self.assertEqual(len(rows), 32)
        self.assertEqual([e for _, e, _ in rows], [f'e{i:03d}' for i in range(32)])
        self.assertEqual(self.inbox.pull_delivery('a', 1), got)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.inbox.pull_delivery('a', 1), range(4)))
        self.assertTrue(all(r == got for r in results))

    def test_reopen_returns_same_batch_and_ticket(self):
        tok, rows = self.inbox.pull_delivery('a', 1)
        del self.inbox
        reopened = Inbox(self.path)
        self.assertEqual(reopened.pull_delivery('a', 1), (tok, rows))

    def test_selective_confirm_reorders_missed_and_new(self):
        tok, rows = self.inbox.pull_delivery('a', 1)  # e000..e031
        # Confirm only index 1 (e001).
        self.assertEqual(self.inbox.finish_delivery('a', 1, tok, (1,)), 'committed')
        self.assertEqual(self.inbox.finish_delivery('a', 1, tok, (1,)), 'stale')
        tok2, rows2 = self.inbox.pull_delivery('a', 1)
        self.assertNotEqual(tok2, tok)
        # The 31 missed entries (e000, e002..e031) fill 31 slots; the next
        # assignment e032 fills the 32nd slot.
        self.assertEqual([e for _, e, _ in rows2],
                         [f'e{i:03d}' for i in ([0] + list(range(2, 33)))])
        # Confirm the whole next window; together with the earlier index-1
        # confirmation this covers e000..e032, so the stream continues at e033.
        self.assertEqual(
            self.inbox.finish_delivery('a', 1, tok2, tuple(range(len(rows2)))),
            'committed')
        tok3, rows3 = self.inbox.pull_delivery('a', 1)
        self.assertEqual([e for _, e, _ in rows3],
                         [f'e{i:03d}' for i in range(33, 65)])

    def test_stale_credentials_and_argument_errors(self):
        tok, _ = self.inbox.pull_delivery('a', 1)
        self.assertEqual(self.inbox.finish_delivery('a', 1, 'unknown', ()), 'stale')
        self.assertEqual(self.inbox.finish_delivery('audit', 1, tok, (0,)), 'stale')
        self.assertEqual(self.inbox.finish_delivery('a', 2, tok, (0,)), 'stale')
        for bad_done in ((1, True), (1, -1), (1, 1), [0], (1.0,), None):
            with self.subTest(bad_done=bad_done):
                with self.assertRaises(ValueError):
                    self.inbox.finish_delivery('a', 1, tok, bad_done)
        with self.assertRaises(ValueError):
            self.inbox.finish_delivery('a', 1, tok, (0, 32))  # batch has 32 rows
        with self.assertRaises(ValueError):
            self.inbox.pull_delivery('a', 0)
        with self.assertRaises(ValueError):
            self.inbox.pull_delivery('a', True)
        with self.assertRaises(ValueError):
            self.inbox.finish_delivery('a', 1, 123, ())
        # Failed bounds validation leaves the open batch usable.
        self.assertEqual(self.inbox.pull_delivery('a', 1)[0], tok)
        self.assertEqual(self.inbox.finish_delivery('a', 1, tok, (0,)), 'committed')

    def test_generation_switch_freezes_history(self):
        tok1, rows1 = self.inbox.pull_delivery('a', 1)
        self.assertEqual(len(rows1), 32)
        # Switch a to generation 2 matching only the e07 segment.
        self.inbox.replace_routes({
            'a': (2, (('s', 'e07'),)),
            'audit': (1, (('s', ''),)),
        })
        self.inbox.accept('s', 'e070', b'70')  # matches gen2 prefix e07
        self.inbox.accept('s', 'e099', b'99')  # matches neither gen2 rule
        t2, r2 = self.inbox.pull_delivery('a', 2)
        self.assertEqual([e for _, e, _ in r2], ['e070'])
        # Gen-1 ticket against gen2 is stale; gen1 history still readable.
        self.assertEqual(self.inbox.finish_delivery('a', 2, tok1, (0,)), 'stale')
        del self.inbox
        reopened = Inbox(self.path)
        self.assertEqual(reopened.pull_delivery('a', 1), (tok1, rows1))


class IndependenceAndArchiveTests(unittest.TestCase):
    def test_legacy_claim_ack_does_not_touch_deliveries(self):
        with tempfile.TemporaryDirectory() as temp:
            inbox = Inbox(Path(temp) / 'inbox.db')
            inbox.replace_routes({'a': (1, (('s', ''),))})
            for i in range(5):
                inbox.accept('s', f'e{i}', b'body')
            token, rows = inbox.claim(('s',), 1000, now=0)
            self.assertEqual(len(rows), 5)
            self.assertEqual(inbox.ack(token, {'s': 5}, now=1), 'committed')
            tok, drows = inbox.pull_delivery('a', 1)
            self.assertEqual(len(drows), 5)
            self.assertEqual(inbox.finish_delivery('a', 1, tok, tuple(range(5))),
                             'committed')
            # Claim/ack state remains independently ended.
            self.assertEqual(inbox.ack(token, {'s': 5}, now=2), 'stale')

    def test_restore_does_not_fanout_or_change_progress(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Inbox(Path(temp) / 'target.db')
            target.replace_routes({'a': (1, (('s', 'keep'),))})
            target.accept('s', 'keep-1', b'live')
            tok, rows = target.pull_delivery('a', 1)
            self.assertEqual(rows, (('s', 'keep-1', b'live'),))
            # Archive contains events the target never saw.
            archive = make_archive([
                ('s', 'arch-1', b'arch1', 'pending'),
                ('s', 'keep-1', b'live', 'pending'),
            ])
            self.assertEqual(target.restore_archive(io.BytesIO(archive), now=0),
                             'restored')
            # Archive-only events produced no deliveries; existing batch intact.
            self.assertEqual(target.pull_delivery('a', 1), (tok, rows))
            self.assertEqual(target.finish_delivery('a', 1, tok, (0,)), 'committed')
            self.assertIsNone(target.pull_delivery('a', 1))
            # The restored archive event is visible through the legacy inbox API.
            self.assertIn(('s', 'arch-1', b'arch1'), target.events())

    def test_existing_old_database_opens(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'old.db'
            old = Inbox(path)
            old.accept('s', 'old-event', b'old-body')
            old.claim(('s',), 100, now=0)
            del old
            # New code opens the old-format database and the new tables appear.
            upgraded = Inbox(path)
            upgraded.replace_routes({'a': (1, (('s', ''),))})
            upgraded.accept('s', 'new-event', b'new')
            got = upgraded.pull_delivery('a', 1)
            self.assertEqual([r[1] for r in got[1]], ['new-event'])


if __name__ == '__main__':
    unittest.main()
