"""Exercise the example's HTTP handling and real SQLite store without a listener."""
from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import io
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ds-vault' / 'examples'))
import server


class StorageTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.clock = patch.object(server.time, 'time', return_value=1788000000)
        self.now = self.clock.start()
        self.addCleanup(self.clock.stop)
        self.store = server.Store(self.folder.name)
        self.addCleanup(lambda: self.store.close())
        self.a, self.b = 'a' * 64, 'b' * 64
        for token, register, reads in [('A', self.a, False), ('B', self.b, False), ('reader', self.a, True)]:
            self.store.run('INSERT INTO logins VALUES (?, ?, ?)', server.sha(token.encode()), register, reads)
        self.box = b'x' * 4096
        self.address = hashlib.sha384(self.box).hexdigest()
        self.path = '/boxes/' + self.address

    def request(self, method, path, status, body=b'', token='A', condition=''):
        request = f'{method} {path} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n{condition}Content-Length: {len(body)}\r\n\r\n'
        h = server.Handler.__new__(server.Handler)
        h.server = SimpleNamespace(store=self.store)
        h.client_address = ('127.0.0.1', 1)
        h.rfile = io.BytesIO(request.encode() + body)
        h.wfile = io.BytesIO()
        h.handle_one_request()
        headers, content = h.wfile.getvalue().split(b'\r\n\r\n', 1)
        code = int(headers.split()[1])
        if isinstance(status, tuple):
            self.assertIn(code, status)
            return code
        self.assertEqual(code, status)
        self.assertIn(b'Cache-Control: no-store', headers)
        return content

    def restart(self):
        self.store.close()
        self.store = server.Store(self.folder.name)

    def test_operator_recovery_after_restart(self):
        for token in ['A', 'B']:
            self.request('PUT', self.path, 204, self.box, token)
        self.request('DELETE', self.path, 403, token='reader')
        self.request('DELETE', self.path, 204)
        self.restart()
        self.request('GET', self.path, 404)
        self.assertEqual(self.request('GET', self.path, 200, token='B'), self.box)
        self.assertFalse(self.store.restore(self.b, self.address))
        self.now.return_value += server.KEPT
        self.store.cleanup()
        self.assertTrue(self.store.restore(self.a, self.address))
        self.assertFalse(self.store.restore(self.a, self.address))
        self.assertEqual(self.request('GET', self.path, 200), self.box)

    def test_repeat_delete_does_not_extend_window(self):
        self.request('PUT', self.path, 204, self.box)
        self.request('DELETE', self.path, 204)
        self.now.return_value += server.KEPT
        self.request('DELETE', self.path, 204)
        self.now.return_value += 1
        self.assertFalse(self.store.restore(self.a, self.address))
        self.restart()
        self.assertIsNone(self.store.run('SELECT 1 FROM boxes'))

    def test_reupload_after_delete(self):
        self.request('PUT', self.path, 204, self.box)
        self.request('DELETE', self.path, 204)
        self.request('PUT', self.path, 422, b'bad')
        self.request('GET', self.path, 404)
        self.request('PUT', self.path, 204, self.box)
        self.now.return_value += server.KEPT + 1
        self.store.cleanup()
        self.assertEqual(self.request('GET', self.path, 200), self.box)

    def test_one_swap_wins_and_survives_restart(self):
        path = '/registers/' + self.a
        self.request('PUT', path, 201, bytes(56), condition='If-None-Match: *\r\n')
        def swap(n):
            try:
                return self.request('PUT', path, (200, 412), bytes([n]) * 56, condition='If-Match: "1"\r\n')
            finally:
                self.store.close()
        with ThreadPoolExecutor(max_workers=12) as pool:
            codes = list(pool.map(swap, range(1, 13)))
        self.assertEqual(codes.count(200), 1)
        self.restart()
        self.assertEqual(self.request('GET', path, 200), (2).to_bytes(8, 'big') + bytes([1 + codes.index(200)]) * 56)

    def test_existing_database(self):
        self.store.close()
        db = sqlite3.connect(self.store.path)
        db.executescript('DROP TABLE boxes; CREATE TABLE boxes(register TEXT, address TEXT, bytes BLOB NOT NULL, PRIMARY KEY(register, address));')
        db.execute('INSERT INTO boxes VALUES (?, ?, ?)', (self.a, self.address, self.box))
        db.commit()
        db.close()
        self.restart()
        self.assertEqual(self.request('GET', self.path, 200), self.box)
        self.request('DELETE', self.path, 204)
        self.assertTrue(self.store.restore(self.a, self.address))

    def test_parcel_expiry_without_uploads(self):
        drop, key = '/drops/' + 'd' * 64, b'k' * 32
        auth = base64.urlsafe_b64encode(key).decode().rstrip('=')
        parcel = b'p' * 16384
        digest = hashlib.sha384(parcel).digest()
        url = drop + '/' + digest.hex()
        self.request('PUT', drop, 204, hashlib.sha384(b'vaults/cloud/1/drop\0' + key).digest())
        self.request('PUT', url, 204, parcel, auth)
        self.now.return_value += server.KEPT - 1
        self.assertEqual(self.request('GET', drop, 200), digest)
        self.assertEqual(self.request('GET', url, 200), parcel)
        self.request('GET', url, 404, token='B')
        self.now.return_value += 1
        self.assertEqual(self.request('GET', drop, 200), b'')
        self.request('GET', url, 404)
        server.Server.service_actions(SimpleNamespace(store=self.store, next_cleanup=0))
        self.assertIsNone(self.store.run('SELECT 1 FROM parcels'))


if __name__ == '__main__':
    unittest.main()
