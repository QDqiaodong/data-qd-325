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
