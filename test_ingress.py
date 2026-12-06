import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import exercise, post, serve
from ingress import Inbox


class IngressTests(unittest.TestCase):
    def test_only_one_verified_payload_survives_restart(self):
        with TemporaryDirectory() as temp:
            self.assertEqual(exercise(Path(temp) / 'events.db'), ((201, 401, 401, 200, 409),
                                                                  (('publisher', 'evt1', b'release-ready'),)))

    def test_simultaneous_duplicate_through_http_creates_one_event(self):
        with TemporaryDirectory() as temp:
            store = Inbox(Path(temp) / 'events.db')
            with serve(store) as port, ThreadPoolExecutor(max_workers=2) as workers:
                statuses = list(workers.map(lambda _: post(port, b'deploy'), range(2)))
            self.assertCountEqual(statuses, (201, 200))
            self.assertEqual(store.events(), (('publisher', 'evt1', b'deploy'),))


class ArchiveTests(unittest.TestCase):
    def _archive(self, events):
        import base64, hashlib, json
        lines = [b'["webhook-inbox",1]']
        digest = hashlib.sha256()
        for sender, event, body, state in events:
            line = json.dumps([sender, event, base64.b64encode(body).decode(), state],
                              separators=(',', ':')).encode()
            digest.update(line + b'\n')
            lines.append(line)
        lines.append(json.dumps(['end', len(events), digest.hexdigest()],
                                separators=(',', ':')).encode())
        return b'\n'.join(lines) + b'\n'

    def test_export_cut_point_excludes_late_events_and_acks(self):
        import io
        with TemporaryDirectory() as temp:
            source = Inbox(Path(temp) / 'source.db')
            source.accept('s', 'done', b'ok')
            token, _rows = source.claim(('s',), 10, now=0)
            source.ack(token, {'s': 1}, now=1)
            source.accept('s', 'z-old', b'zz')
            source.accept('s', 'a-tail', b'aa')

            class Sink:
                lines = 0

                def write(self, data):
                    data = bytes(data)
                    self.output.write(data)
                    self.lines += data.count(b'\n')
                    if self.lines == 2:
                        other = Inbox(Path(temp) / 'source.db')
                        lease, _ = other.claim(('s',), 100, now=100)
                        other.ack(lease, {'s': 1}, now=101)
                        other.accept('s', 'late', b'late')
                    return len(data)

            sink = Sink()
            sink.output = io.BytesIO()
            count = source.write_archive(sink, scratch_dir=temp)
            lines = sink.output.getvalue().split(b'\n')
            self.assertEqual(count, 3)
            self.assertEqual(lines[0], b'["webhook-inbox",1]')
            self.assertIn(b'["s","z-old","eno=","pending"]', lines)
            self.assertNotIn(b'late', sink.output.getvalue())

    def test_restore_busy_then_restores_and_keeps_http_contract(self):
        import io
        with TemporaryDirectory() as temp:
            archive = self._archive([('s', 'done', b'ok', 'committed'),
                                     ('s', 'z-old', b'zz', 'pending'),
                                     ('s', 'a-tail', b'aa', 'pending')])
            target = Inbox(Path(temp) / 'target.db')
            target.accept('s', 'target-first', b'f')
            target.accept('s', 'done', b'ok')
            token, rows = target.claim(('s',), 100, now=50)
            self.assertIn(('s', 'done', b'ok'), rows)
            self.assertEqual(target.restore_archive(io.BytesIO(archive), now=51), 'busy')
            self.assertEqual(target.events(), (('s', 'done', b'ok'), ('s', 'target-first', b'f')))
            self.assertEqual(target.restore_archive(io.BytesIO(archive), now=81), 'restored')
            token, rows = target.claim(('s',), 100, now=82)
            self.assertEqual(tuple(row[:2] for row in rows),
                             (('s', 'target-first'), ('s', 'z-old'), ('s', 'a-tail')))
            self.assertEqual(target.accept('s', 'done', b'ok'), 200)
            self.assertEqual(target.accept('s', 'done', b'other'), 409)

    def test_restore_conflict_surfaces_when_trailer_is_read(self):
        import io
        with TemporaryDirectory() as temp:
            target = Inbox(Path(temp) / 'target.db')
            target.accept('s', 'target-first', b'f')
            body = self._archive([('s', 'target-first', b'f', 'pending'),
                                  ('s', 'z-old', b'zz', 'pending'),
                                  ('s', 'a-tail', b'one', 'pending')])
            parts = body.split(b'\n')
            event_lines = b'\n'.join(parts[:4]) + b'\n'
            trailer = parts[4]

            class Source:
                def __init__(self):
                    self.buffer = event_lines
                    self.trailer = trailer

                def read(self, size):
                    if self.buffer:
                        data, self.buffer = self.buffer, b''
                        return data
                    if self.trailer is not None:
                        target.accept('s', 'a-tail', b'conflict-body')
                        data, self.trailer = self.trailer + b'\n', None
                        return data
                    return b''

            self.assertEqual(target.restore_archive(Source(), now=0), 'conflict')
            self.assertEqual(target.events(), (('s', 'a-tail', b'conflict-body'),
                                               ('s', 'target-first', b'f')))

    def test_malformed_archives_raise_and_leave_target_unchanged(self):
        import io
        with TemporaryDirectory() as temp:
            target = Inbox(Path(temp) / 'target.db')
            target.accept('s', 'kept', b'body')
            good = self._archive([('s', 'a', b'a', 'pending')])
            variants = [good[:-5],                                     # truncated
                        good.replace(b'"pending"', b'"odd"'),         # bad state
                        self._archive([('s', 'a', b'a', 'pending'),
                                       ('s', 'a', b'b', 'pending')]),  # duplicate
                        b'["webhook-inbox",1]\n["s","a","@@","pending"]\n']
            for data in variants:
                with self.assertRaises(ValueError):
                    target.restore_archive(io.BytesIO(data), now=0)
            self.assertEqual(target.events(), (('s', 'kept', b'body'),))
