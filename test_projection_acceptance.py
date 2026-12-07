"""End-to-end acceptance tests for grouped projections.

These exercise the full published contract: real HTTP delivery, a pump that
is killed inside ``after_publish`` (a separate process, not just an
exception), reopening with the original arguments, cross-process reads of
the projection, the bound generation draining to no remaining parts while a
normal subscriber still sees the original batches, and 200/409 HTTP retries.
"""
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import time
import unittest
import urllib.request
import urllib.error
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from ingress import Inbox, Projection, handler, signature


DEMO_KEY = b'test-only-demo-key-' * 2
SENDER = 'publisher'
PROJ_SUB = 'proj-sub'
PLAIN_SUB = 'plain-sub'
GEN = 1


def part_body(group, index, count, key, expect, value):
    return json.dumps(
        {'group': group, 'index': index, 'count': count, 'key': key,
         'expect': expect, 'value': value},
        separators=(',', ':')).encode('utf-8')


@contextmanager
def serve(inbox):
    application = handler(inbox, {SENDER: DEMO_KEY}, clock=lambda: 1_000_000)
    with ThreadingHTTPServer(('127.0.0.1', 0), application) as server:
        worker = Thread(target=server.serve_forever,
                        kwargs={'poll_interval': 0.01})
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def http_post(port, event, body):
    stamp = str(1_000_000)
    digest = signature(DEMO_KEY, SENDER, event, stamp, body)
    conn = HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.request('POST', '/webhooks', body, {
            'X-Sender': SENDER, 'X-Event': event, 'X-Time': stamp,
            'X-Signature': digest})
        with conn.getresponse() as response:
            return response.status
    finally:
        conn.close()


WORKER_SOURCE = textwrap.dedent('''
    import json
    import os
    import sys

    sys.path.insert(0, '__PROJECT__')
    from ingress import Inbox, Projection

    inbox_path, proj_path, mode, marker = sys.argv[1:5]

    if mode == 'b-pump':
        def after_publish(sender, group, result):
            with open(marker, 'w') as handle:
                handle.write(group + ':' + result)
            # Hard exit exactly inside the callback, before the triggering
            # source delivery is confirmed.
            os._exit(7)

        projection = Projection(inbox_path, proj_path, '__SUB__', __GEN__,
                                after_publish=after_publish)
        projection.pump()
    elif mode == 'resume':
        projection = Projection(inbox_path, proj_path, '__SUB__', __GEN__)
        total = projection.pump()
        with open(marker, 'w') as handle:
            json.dump({'processed': total,
                       'shared': projection.get('shared'),
                       'b': projection.outcome('__SENDER__', 'b'),
                       'g': projection.outcome('__SENDER__', 'g'),
                       'c': projection.outcome('__SENDER__', 'c')},
                      handle)
    else:
        raise SystemExit('unknown mode ' + mode)
''').replace('__PROJECT__', os.path.dirname(os.path.abspath(__file__))) \
   .replace('__SUB__', PROJ_SUB) \
   .replace('__GEN__', str(GEN)) \
   .replace('__SENDER__', SENDER)


class HttpAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        base = Path(self.temp.name)
        self.inbox_path = base / 'inbox.db'
        self.proj_path = base / 'proj.db'
        self.worker_path = base / 'worker.py'
        self.worker_path.write_text(WORKER_SOURCE)
        self.inbox = Inbox(self.inbox_path)
        # The projection generation and an independent normal subscription
        # both match every event of the publisher.
        self.inbox.replace_routes({
            PROJ_SUB: (GEN, ((SENDER, ''),)),
            PLAIN_SUB: (GEN, ((SENDER, ''),)),
        })

    def tearDown(self):
        self.temp.cleanup()

    def _run_worker(self, mode, marker, *, mem_limit_kib=None):
        args = [sys.executable, '-I', str(self.worker_path),
                str(self.inbox_path), str(self.proj_path), mode, str(marker)]
        if mem_limit_kib is not None:
            bash = f'ulimit -v {mem_limit_kib}; exec "$@"'
            args = ['bash', '-c', bash, 'bash', *args]
        return subprocess.run(args, cwd=str(Path(self.temp.name)),
                              capture_output=True, text=True, timeout=120)

    def test_full_published_scenario_with_subprocess_kill(self):
        g_count = 1280
        with serve(self.inbox) as port:
            # 1. First 32 parts of the large group g over real HTTP.
            for index in range(32):
                status = http_post(
                    port, f'g-p{index:04d}',
                    part_body('g', index, g_count, f'gkey-{index:04d}',
                              0, f'gvalue-{index}'))
                self.assertEqual(status, 201)

            # 2. First pump: g is still incomplete, so no terminal outcome.
            marker = Path(self.temp.name) / 'm1.json'
            run = self._run_worker('resume', marker)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(json.loads(marker.read_text())['processed'], 32)
            projection = Projection(self.inbox_path, self.proj_path,
                                    PROJ_SUB, GEN)
            self.assertIsNone(projection.outcome(SENDER, 'g'))
            self.assertIsNone(projection.get('shared'))

            # 3. Single-part group b updates shared from version 0.
            self.assertEqual(http_post(
                port, 'b-0',
                part_body('b', 0, 1, 'shared', 0, 'from-b')), 201)
            # 4. The final part of g: it carries the shared key with the
            #    stale expectation of version 0.
            self.assertEqual(http_post(
                port, f'g-p{g_count - 1:04d}',
                part_body('g', g_count - 1, g_count, 'shared', 0,
                          'from-g')), 201)
            # 5. Single-part group c updates shared from version 1.
            self.assertEqual(http_post(
                port, 'c-0',
                part_body('c', 0, 1, 'shared', 1, 'from-c')), 201)

            # 6. Pump in a separate process; it is hard-killed inside the
            #    after_publish callback for group b.
            kill_marker = Path(self.temp.name) / 'killed'
            killed = self._run_worker('b-pump', kill_marker)
            self.assertEqual(killed.returncode, 7, killed.stderr)
            self._wait_for(kill_marker)
            self.assertEqual(kill_marker.read_text(), 'b:applied')

            # 7. Another process reads the durable state immediately:
            #    shared is already at version 1.
            reader = Projection(self.inbox_path, self.proj_path,
                                PROJ_SUB, GEN)
            self.assertEqual(reader.get('shared'), (1, 'from-b'))
            self.assertEqual(reader.outcome(SENDER, 'b'), 'applied')

            # 8. Reopen and resume with the original arguments.
            resume_marker = Path(self.temp.name) / 'resume.json'
            resumed = self._run_worker('resume', resume_marker)
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            result = json.loads(resume_marker.read_text())

        # b stays applied (no double application).  g never fully assembled
        # (its middle parts never arrived), so it has no terminal outcome and
        # none of its unique keys were written; c advances shared to v2.
        self.assertEqual(result['b'], 'applied')
        self.assertIsNone(result['g'])
        self.assertEqual(result['c'], 'applied')
        self.assertEqual(result['shared'], [2, 'from-c'])
        self.assertIsNone(reader.get('gkey-0000'))
        self.assertIsNone(reader.get(f'gkey-{g_count - 2:04d}'))
        self.assertIsNone(reader.outcome(SENDER, 'g'))

        # 9. The bound projection generation can pull no remaining parts.
        self.assertIsNone(self.inbox.pull_delivery(PROJ_SUB, GEN))
        # 10. The independent normal subscriber still reads the original
        #     first 32-row batch, unchanged.
        ticket, rows = self.inbox.pull_delivery(PLAIN_SUB, GEN)
        self.assertEqual(len(rows), 32)
        self.assertEqual(rows[0][:2], (SENDER, 'g-p0000'))

        # 11. Retries over HTTP keep their 200/409 semantics, including for
        #     parts already consumed by the projection.
        with serve(self.inbox) as port:
            identical = http_post(
                port, 'g-p0000',
                part_body('g', 0, g_count, 'gkey-0000', 0, 'gvalue-0'))
            self.assertEqual(identical, 200)
            conflicting = http_post(
                port, 'g-p0000',
                part_body('g', 0, g_count, 'gkey-0000', 0, 'tampered'))
            self.assertEqual(conflicting, 409)

    @staticmethod
    def _wait_for(path, timeout=10.0):
        deadline = time.monotonic() + timeout
        while not path.exists():
            if time.monotonic() > deadline:
                raise AssertionError(f'{path} never appeared')
            time.sleep(0.02)


class LargeGroupMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        base = Path(self.temp.name)
        self.inbox_path = base / 'inbox.db'
        self.proj_path = base / 'proj.db'
        self.worker_path = base / 'worker.py'
        self.worker_path.write_text(textwrap.dedent('''
            import json
            import resource
            import sys

            sys.path.insert(0, {project!r})
            from ingress import Inbox, Projection

            inbox_path, proj_path, stage = sys.argv[1:4]
            SENDER, SUB, GEN = {sender!r}, {sub!r}, 1
            value = 'v' * 60000
            count = 1280
            inbox = Inbox(inbox_path)

            if stage == 'fill':
                inbox.replace_routes({{SUB: (GEN, ((SENDER, ''),))}})
                # Deliver all but the final part; the pump stops in the
                # missing-part state and must not lose any takeover.
                for index in range(count - 1):
                    body = json.dumps(
                        {{'group': 'g', 'index': index, 'count': count,
                         'key': f'k{{index:04d}}', 'expect': 0,
                         'value': value}},
                        separators=(',', ':')).encode('utf-8')
                    inbox.accept(SENDER, f'e{{index:04d}}', body)
                print('filled')
            else:
                projection = Projection(inbox_path, proj_path, SUB, GEN)
                if stage == 'pump-missing':
                    # Leave the final part missing; the pump must still
                    # return promptly with the group open.
                    processed = projection.pump()
                    assert processed == count - 1, processed
                    assert projection.outcome(SENDER, 'g') is None
                elif stage == 'pump-finish':
                    # Reopen, deliver the last part, then publish the group
                    # inside the same 64 MiB address space.
                    body = json.dumps(
                        {{'group': 'g', 'index': count - 1,
                         'count': count, 'key': f'k{{count - 1:04d}}',
                         'expect': 0, 'value': value}},
                        separators=(',', ':')).encode('utf-8')
                    inbox.accept(SENDER, f'e{{count - 1:04d}}', body)
                    projection = Projection(inbox_path, proj_path, SUB, GEN)
                    projection.pump()
                    outcome = projection.outcome(SENDER, 'g')
                    assert outcome == 'applied', outcome
                    assert projection.get('k0000') == (1, value)
                    assert projection.get('k1279') == (1, value)
                    print('outcome', outcome)
                peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                print('peak-rss-kib', peak)
        ''').format(project=os.path.dirname(os.path.abspath(__file__)),
                    sender=SENDER, sub=PROJ_SUB))

    def tearDown(self):
        self.temp.cleanup()

    def _run(self, stage, mem_limit_kib):
        args = [sys.executable, '-I', str(self.worker_path),
                str(self.inbox_path), str(self.proj_path), stage]
        bash = f'ulimit -v {mem_limit_kib}; exec "$@"'
        return subprocess.run(['bash', '-c', bash, 'bash', *args],
                              capture_output=True, text=True, timeout=300)

    def test_1280_large_parts_inside_64mib_address_space(self):
        # Filling the inbox is allowed its own (larger) budget; the pump
        # itself is the operation the contract constrains to 64 MiB.
        fill = self._run('fill', 512 * 1024)
        self.assertEqual(fill.returncode, 0, fill.stderr)

        missing = self._run('pump-missing', 64 * 1024)
        self.assertEqual(missing.returncode, 0, missing.stderr)
        self.assertIn('filled', fill.stdout)
        # Reopen after stopping in the missing-part state: no part may be
        # lost, and the completed group publishes within 64 MiB.
        finish = self._run('pump-finish', 64 * 1024)
        self.assertEqual(finish.returncode, 0, finish.stderr)
        self.assertIn('applied', finish.stdout)
        # The pump itself must fit inside the 64 MiB address space; RSS
        # (resident pages) is the stricter practical measure.
        peak_kib = int(finish.stdout.split('peak-rss-kib', 1)[1].strip())
        self.assertLess(peak_kib, 64 * 1024, peak_kib)


if __name__ == '__main__':
    unittest.main()
