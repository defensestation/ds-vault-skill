#!/usr/bin/env python3
"""An example connector: a vault in a folder on one computer.

It follows section 12 of the format and passes scripts/test-backend.mjs. Copy
its shape for other services. It needs macOS or Linux, because it uses flock.
Set VAULT_FOLDER to an empty folder. It holds no vault key and needs none.
"""
import base64, fcntl, hashlib, json, os, re, struct, sys, tempfile

ROOT = os.environ["VAULT_FOLDER"]


def write(path, data):
    """Write a whole file or nothing, and flush it before it becomes visible."""
    folder = os.path.dirname(path)
    fd, temporary = tempfile.mkstemp(dir=folder)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)
    fd = os.open(folder, os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def answer(request):
    op, register = request["op"], request["register"]
    if not re.fullmatch("[0-9a-f]{64}", register):
        return {"refused": True}
    base = os.path.join(ROOT, "vaults-1", register)

    if op.startswith("box-"):
        address = request["address"]
        if not re.fullmatch("[0-9a-f]{96}", address):
            return {"refused": True}
        path = os.path.join(base, "boxes", address[:2], address)
        if op == "box-get":
            data = read(path)
            return {"missing": True} if data is None else {"bytes": base64.b64encode(data).decode()}
        if op == "box-put":
            data = base64.b64decode(request["bytes"], validate=True)
            if hashlib.sha384(data).hexdigest() != address:
                return {"refused": True}
            if read(path) != data:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                write(path, data)
            return {"ok": True}

    path = os.path.join(base, "register")
    if op == "register-read":
        value = read(path)
        return {"missing": True} if value is None else {"value": base64.b64encode(value).decode()}
    if op in ("register-create", "register-swap"):
        tip = base64.b64decode(request["tip"], validate=True)
        if len(tip) != 56:
            return {"refused": True}
        if op == "register-swap" and read(path) is None:
            return {"missing": True}
        os.makedirs(base, exist_ok=True)
        # The system drops this lock by itself if the program is stopped.
        with open(path + ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            old = read(path)
            if op == "register-create":
                if old is not None:
                    return {"refused": True}
                slot = 0
            else:
                if old is None:
                    return {"missing": True}
                slot = struct.unpack(">Q", old[:8])[0]
                if str(slot) != request["slot"]:
                    return {"refused": True}
            value = struct.pack(">Q", slot + 1) + tip
            write(path, value)
        return {"value": base64.b64encode(value).decode()}
    raise ValueError("unknown request")


json.dump(answer(json.load(sys.stdin)), sys.stdout)
