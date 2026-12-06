from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from ingress import Inbox, handler, signature


DEMO_KEY = b'test-only-demo-key-' * 2
NOW = 1_000


@contextmanager
def serve(inbox):
    application = handler(inbox, {'publisher': DEMO_KEY}, clock=lambda: NOW)
    with ThreadingHTTPServer(('127.0.0.1', 0), application) as server:
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def post(port, body, *, event='evt1', stamped=NOW, signed_body=None):
    stamp = str(stamped)
    digest = signature(DEMO_KEY, 'publisher', event, stamp, body if signed_body is None else signed_body)
    conn = HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        conn.request('POST', '/webhooks', body, {'X-Sender': 'publisher', 'X-Event': event, 'X-Time': stamp,
                                               'X-Signature': digest})
        with conn.getresponse() as response:
            return response.status
    finally:
        conn.close()


def exercise(path):
    with serve(Inbox(path)) as port:
        created = post(port, b'release-ready')
        changed = post(port, b'changed', event='evt2', signed_body=b'original')
        stale = post(port, b'old', event='evt3', stamped=NOW - 61)
    inbox = Inbox(path)
    with serve(inbox) as port:
        replayed = post(port, b'release-ready')
        conflict = post(port, b'new-body')
    return (created, changed, stale, replayed, conflict), inbox.events()


if __name__ == '__main__':
    with TemporaryDirectory() as temp:
        assert exercise(Path(temp) / 'events.db') == ((201, 401, 401, 200, 409),
                                                      (('publisher', 'evt1', b'release-ready'),))
        print('created=201 changed=401 stale=401 replay=200 conflict=409 persisted=1')
