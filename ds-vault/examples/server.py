"""A small server for DS Vault: boxes, registers and one login per device.

Follows "Hosted service" in section 12 of the format. It never holds a key and
can't read a box. Standard library only. Put it behind a proxy that adds TLS
and limits requests. It listens on this computer only.

It reads one JSON object per line from standard input, and answers each one:
  {"state": folder, "port": number}              start            {"ready": true}
  {"login": {"token": text, "register": hex}}    add a login      {"ok": true}
   with "read": true, it can fetch and never change anything
  {"restore": {"register": hex, "address": hex}}  operator only    {"ok": boolean}
  {"revoke": token}                              end a login      {"ok": true}
"""
import base64, hashlib, json, os, re, socket, sqlite3, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LARGEST = 16 * 1024 * 1024
BOX, REGISTER = re.compile(r"/boxes/([0-9a-f]{96})"), re.compile(r"/registers/([0-9a-f]{64})")
DROP = re.compile(r"/drops/([0-9a-f]{64})(?:/([0-9a-f]{96}))?")
# Parcels, and pieces of files. A drop holds this much and keeps it 30 days.
PARCELS, DROP_LIMIT, KEPT = {16384, 32768, 65536, 131072, 262144, 1048576}, 256 * 1024 * 1024, 30 * 86400
SLOT = re.compile(r'"(0|[1-9][0-9]{0,19})"')
sha = lambda x: hashlib.sha256(x).hexdigest()


class Store:
    def __init__(self, folder):
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self.path, self.local = os.path.join(folder, "vaults.db"), threading.local()
        self.db().executescript("""
            CREATE TABLE IF NOT EXISTS logins (digest TEXT PRIMARY KEY, register TEXT NOT NULL, reads INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS boxes (register TEXT, address TEXT, bytes BLOB NOT NULL, PRIMARY KEY (register, address));
            CREATE TABLE IF NOT EXISTS registers (register TEXT PRIMARY KEY, slot INTEGER NOT NULL, tip BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS drops (id TEXT PRIMARY KEY, register TEXT NOT NULL, token TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS parcels (drop_id TEXT, address TEXT, bytes BLOB NOT NULL, came INTEGER NOT NULL, PRIMARY KEY (drop_id, address));""")

        # Upgrade existing examples without rewriting any stored box.
        if "deleted_at" not in {row[1] for row in self.db().execute("PRAGMA table_info(boxes)")}:
            self.run("ALTER TABLE boxes ADD COLUMN deleted_at INTEGER")
        self.run("CREATE INDEX IF NOT EXISTS box_deletions ON boxes(deleted_at) WHERE deleted_at IS NOT NULL")
        self.run("CREATE INDEX IF NOT EXISTS parcel_arrivals ON parcels(came)")
        self.cleanup()

    def cleanup(self):
        cutoff = int(time.time()) - KEPT
        self.run("DELETE FROM parcels WHERE came <= ?", cutoff)
        self.run("DELETE FROM boxes WHERE deleted_at < ?", cutoff)

    def restore(self, register, address):
        # Only the private operator interface can undo a deletion. Repeated
        # DELETE requests do not extend the retention period.
        return self.run("UPDATE boxes SET deleted_at = NULL WHERE register = ? AND address = ? AND deleted_at >= ?",
                        register, address, int(time.time()) - KEPT) == 1

    def db(self):
        if not hasattr(self.local, "db"):
            # Each statement is its own transaction, on disk before it returns.
            self.local.db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            self.local.db.execute("PRAGMA journal_mode = WAL")
            self.local.db.execute("PRAGMA synchronous = FULL")
        return self.local.db

    def close(self):
        if hasattr(self.local, "db"):
            self.local.db.close()
            del self.local.db

    def run(self, sql, *values):
        cursor = self.db().execute(sql, values)
        return cursor.rowcount if cursor.description is None else cursor.fetchone()


class Handler(BaseHTTPRequestHandler):
    protocol_version, timeout, server_version, sys_version = "HTTP/1.1", 30, "vault", ""

    def log_message(self, *_):  # no log: addresses, times and tokens stay out of it
        pass

    unread = False

    def finish(self):
        if self.unread:
            self.let_go()
        super().finish()
        self.server.store.close()

    def let_go(self):
        """Refused before the whole body arrived. Hanging up at once would lose
        the refusal on its way, so take in a little more and throw it away."""
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(2)
            end = time.monotonic() + 5
            while time.monotonic() < end and self.connection.recv(65536):
                pass
        except OSError:
            pass

    def answer(self, status, body=b"", **headers):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers.items():
            self.send_header(name, value)
        if self.unread:  # never treat the rest of this request as the next one
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def value(self, status, slot, tip):
        self.answer(status, slot.to_bytes(8, "big") + tip, ETag=f'"{slot}"')

    def read(self, most):
        """The whole body, or None if it is too large or was cut off."""
        length = int(self.headers["Content-Length"])
        if length > most:
            return None
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            raise ConnectionError
        self.unread = False
        return body

    def handle_request(self):
        length = self.headers.get("Content-Length", "0")
        self.unread = length != "0" or "Transfer-Encoding" in self.headers
        kind, _, token = self.headers.get("Authorization", "").partition(" ")
        login = kind == "Bearer" and token and self.server.store.run("SELECT register, reads FROM logins WHERE digest = ?", sha(token.encode()))
        drop = DROP.fullmatch(self.path)
        if not login and drop and drop[2] and self.command == "PUT" and kind == "Bearer":
            return self.leave(drop[1], drop[2], token)
        if not login:
            return self.answer(401, **{"WWW-Authenticate": "Bearer"})
        # A read-only member.
        if login[1] and self.command != "GET":
            return self.answer(403)
        if self.command == "PUT" and not re.fullmatch(r"[0-9]{1,15}", self.headers.get("Content-Length", "")):
            return self.answer(411)
        if box := BOX.fullmatch(self.path):
            return self.box(login[0], box[1])
        if drop:
            return self.drop(login[0], drop[1], drop[2])
        register = REGISTER.fullmatch(self.path)
        # Another vault's register looks exactly like one that doesn't exist.
        if register and register[1] == login[0]:
            return self.register(login[0])
        self.answer(404)

    def box(self, register, address):
        store = self.server.store
        if self.command == "GET":
            found = store.run("SELECT bytes FROM boxes WHERE register = ? AND address = ? AND deleted_at IS NULL", register, address)
            return self.answer(200, found[0], **{"Content-Type": "application/octet-stream"}) if found else self.answer(404)
        if self.command == "PUT":
            body = self.read(LARGEST)
            if body is None:
                return self.answer(413)
            if hashlib.sha384(body).hexdigest() != address:
                return self.answer(422)
            store.run("""INSERT INTO boxes(register, address, bytes) VALUES (?, ?, ?)
                         ON CONFLICT(register, address) DO UPDATE SET bytes = excluded.bytes, deleted_at = NULL
                         WHERE boxes.deleted_at IS NOT NULL OR boxes.bytes != excluded.bytes""", register, address, body)
            return self.answer(204)
        if self.command == "DELETE":
            store.run("UPDATE boxes SET deleted_at = ? WHERE register = ? AND address = ? AND deleted_at IS NULL",
                      int(time.time()), register, address)
            return self.answer(204)
        self.answer(405, Allow="GET, PUT, DELETE")

    def leave(self, drop, address, token):
        """Someone with only the drop's token leaves a parcel. They can't see more."""
        store = self.server.store
        try:
            secret = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        except ValueError:
            secret = b""
        proof = hashlib.sha384(b"vaults/cloud/1/drop\0" + secret).hexdigest()
        if len(secret) != 32 or not store.run("SELECT 1 FROM drops WHERE id = ? AND token = ?", drop, proof):
            return self.answer(401, **{"WWW-Authenticate": "Bearer"})
        if not re.fullmatch(r"[0-9]{1,15}", self.headers.get("Content-Length", "")):
            return self.answer(411)
        if int(self.headers["Content-Length"]) not in PARCELS:
            return self.answer(413)
        body = self.read(max(PARCELS))
        if hashlib.sha384(body).hexdigest() != address:
            return self.answer(422)
        now = int(time.time())
        store.run("DELETE FROM parcels WHERE came <= ?", now - KEPT)
        # One statement checks the limit and stores, so many senders can't pass it.
        made = store.run("INSERT OR REPLACE INTO parcels SELECT ?, ?, ?, ? WHERE (SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM parcels WHERE drop_id = ?) + ? <= ?",
                         drop, address, body, now, drop, len(body), DROP_LIMIT)
        self.answer(204 if made else 507)

    def drop(self, register, drop, address):
        store = self.server.store
        owner = store.run("SELECT register FROM drops WHERE id = ?", drop)
        if not address and self.command == "PUT":
            proof = self.read(4096)
            if proof is None or len(proof) != 48:
                return self.answer(400)
            store.run("INSERT INTO drops VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET token = excluded.token WHERE register = excluded.register", drop, register, proof.hex())
            mine = store.run("SELECT 1 FROM drops WHERE id = ? AND register = ?", drop, register)
            return self.answer(204 if mine else 404)
        if not owner or owner[0] != register:
            return self.answer(404)
        if self.command == "GET" and not address:
            rows = store.db().execute("SELECT address FROM parcels WHERE drop_id = ? AND came > ? ORDER BY came, address", (drop, int(time.time()) - KEPT)).fetchall()
            return self.answer(200, b"".join(bytes.fromhex(x[0]) for x in rows))
        if self.command == "GET":
            found = store.run("SELECT bytes FROM parcels WHERE drop_id = ? AND address = ? AND came > ?",
                              drop, address, int(time.time()) - KEPT)
            return self.answer(200, found[0]) if found else self.answer(404)
        if self.command == "DELETE":
            if not address:
                store.run("DELETE FROM drops WHERE id = ?", drop)
            store.run("DELETE FROM parcels WHERE drop_id = ? AND (? IS NULL OR address = ?)", drop, address, address)
            return self.answer(204)
        self.answer(405, Allow="GET, DELETE" if address else "GET, PUT, DELETE")

    def register(self, register):
        store = self.server.store
        if self.command == "GET":
            found = store.run("SELECT slot, tip FROM registers WHERE register = ?", register)
            return self.value(200, *found) if found else self.answer(404)
        if self.command != "PUT":
            return self.answer(405, Allow="GET, PUT")
        tip, match, none = self.read(4096), self.headers.get("If-Match"), self.headers.get("If-None-Match")
        if match is None and none is None:
            return self.answer(428)
        if tip is None or len(tip) != 56 or (match is None) == (none is None) or none not in (None, "*"):
            return self.answer(400)
        if none:
            made = store.run("INSERT OR IGNORE INTO registers VALUES (?, 1, ?)", register, tip)
            return self.value(201, 1, tip) if made else self.answer(412)
        slot = SLOT.fullmatch(match)
        if not slot:
            return self.answer(400)
        slot = int(slot[1])
        # One statement compares and replaces, so two devices can't both win.
        if slot < 2**63 - 1 and store.run("UPDATE registers SET slot = slot + 1, tip = ? WHERE register = ? AND slot = ?", tip, register, slot):
            return self.value(200, slot + 1, tip)
        self.answer(412 if store.run("SELECT 1 FROM registers WHERE register = ?", register) else 404)

    do_GET = do_PUT = do_DELETE = do_HEAD = do_POST = do_PATCH = do_OPTIONS = handle_request


class Server(ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 128

    next_cleanup = 0

    def service_actions(self):
        # serve_forever calls this even when no new parcels arrive.
        now = time.monotonic()
        if now >= self.next_cleanup:
            self.store.cleanup()
            self.next_cleanup = now + 3600

    def handle_error(self, *_):  # a cut connection is normal
        pass


def main():
    server = None
    for line in sys.stdin:
        q = json.loads(line)
        if "state" in q:
            server = Server(("127.0.0.1", q["port"]), Handler)
            server.store = Store(q["state"])
            threading.Thread(target=server.serve_forever, daemon=True).start()
            print(json.dumps({"ready": True}), flush=True)
            continue
        if "login" in q:
            token, register = q["login"]["token"], q["login"]["register"]
            if len(token) < 43 or not re.fullmatch(r"[0-9a-f]{64}", register):
                raise SystemExit("bad login")
            server.store.run("INSERT INTO logins VALUES (?, ?, ?)", sha(token.encode()), register, bool(q["login"].get("read")))
        elif "restore" in q:
            box = q["restore"]
            ok = server.store.restore(box["register"], box["address"])
            print(json.dumps({"ok": ok}), flush=True)
            continue
        elif "revoke" in q:
            server.store.run("DELETE FROM logins WHERE digest = ?", sha(q["revoke"].encode()))
        print(json.dumps({"ok": True}), flush=True)


if __name__ == "__main__":
    main()
