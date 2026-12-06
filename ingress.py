"""Authenticate and persist webhook events from configured senders."""
import hashlib
import hmac
import re
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler


IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,64}')
TIMESTAMP = re.compile(r'[0-9]{1,12}')
SIGNATURE = re.compile(r'[0-9a-f]{64}')
MAX_BODY = 65536


def signature(key, sender, event, timestamp, body):
    prefix = f'webhook-inbox-v1\n{sender}\n{event}\n{timestamp}\n'.encode('ascii')
    return hmac.new(key, prefix + body, hashlib.sha256).hexdigest()


class Inbox:
    def __init__(self, path):
        self.path = path
        with self._db() as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS events (sender TEXT, event TEXT, body BLOB, '
                       'PRIMARY KEY(sender,event))')

    def _db(self):
        return closing(sqlite3.connect(self.path, timeout=3))

    def accept(self, sender, event, body):
        with self._db() as db, db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT body FROM events WHERE sender=? AND event=?', (sender, event)).fetchone()
            if existing is not None:
                return 200 if existing[0] == body else 409
            db.execute('INSERT INTO events VALUES (?,?,?)', (sender, event, body))
            return 201

    def events(self):
        with self._db() as db:
            return tuple(db.execute('SELECT sender,event,body FROM events ORDER BY sender,event'))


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
