#!/usr/bin/env python3
"""Serve one private 31337 payment ledger on numeric loopback (Python 3.11+, POSIX).

The operator supplies a genesis JSON with profile="shrincs-private-v1", chain_id=31337,
sender, decimal balance, network_salt, native_sha256 and guest_sha256. Hex uses a 0x
prefix. The funded sender comes from the wallet's public birth commitment before launch.
Pair the wallet out of band with the genesis hash and a private 32-byte hex key file.

Each block executes with the pinned native OS executor. The guest binary identifies
the matching RISC-V program; these local receipts attest to native execution only.
The database stores raw frames and receipts for deterministic replay. The on-chain
signature domain uses chain ID 31337, so independently funded private networks
should use independently generated sender keys.

Offline export takes --export-witness-height HEIGHT and --export-witness-dir NEW_DIR
instead of --auth-key. Stop the serving node first so the exporter can acquire the
writer lock. It reopens the existing datadir, replays its entire journal, and writes
witness.u32le and statement.json under NEW_DIR after checking the selected receipt.
"""
import argparse
import contextlib
import errno
import fcntl
import hashlib
import hmac
import os
import http.server
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import socket
import stat
import sys
import tempfile
import threading
import urllib.parse

PROFILE = "shrincs-private-v1"
MAX_HEIGHT = 256


class Invalid(ValueError):
    code = -32000


class BadParams(Invalid):
    code = -32602


class BadEnvelope(Invalid):
    code = -32600


class BadJSON(Invalid):
    code = -32700


class UnknownMethod(Invalid):
    code = -32601


def require(condition, reason, error=Invalid):
    if not condition:
        raise error(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def parse(data):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, "duplicate JSON field")
            result[k] = v
        return result
    def constant(_):
        raise Invalid("invalid JSON number")
    try:
        return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as err:
        raise BadJSON("invalid JSON") from err


def exact(value, keys, error=BadParams):
    require(isinstance(value, dict) and value.keys() == set(keys), "unexpected fields", error)


def hexstr(value, size):
    require(isinstance(value, str) and len(value) == 2 + 2 * size and
            re.fullmatch(r"0x[0-9a-f]+", value), "expected canonical lowercase hex", BadParams)
    return value


def digest(path):
    with path.open("rb") as f:
        return "0x" + hashlib.file_digest(f, "sha256").hexdigest()


def profile(args):
    with args.genesis.open("rb") as source:
        encoded = source.read(4097)
    require(len(encoded) <= 4096, "oversize genesis")
    config = parse(encoded)
    exact(config, ("profile", "chain_id", "sender", "balance", "network_salt", "native_sha256", "guest_sha256"))
    require(config["profile"] == PROFILE and type(config["chain_id"]) is int and config["chain_id"] == 31337,
            "unsupported private chain")
    hexstr(config["sender"], 20)
    for k in ("network_salt", "native_sha256", "guest_sha256"):
        hexstr(config[k], 32)
    amount = config["balance"]
    require(isinstance(amount, str) and re.fullmatch(r"[1-9][0-9]{0,77}", amount) and int(amount) < 2**256,
            "invalid genesis balance")
    require(digest(args.guest) == config["guest_sha256"], "guest digest mismatch")
    return config


def no_extended_grants(fd):
    # On Linux the POSIX ACL mask is reflected in group mode bits. macOS
    # grants can extend mode 0700/0600 independently of those bits.
    if sys.platform != "darwin":
        return
    import ctypes as c
    lib = c.CDLL(None, use_errno=True)
    lib.acl_get_fd_np.argtypes = [c.c_int, c.c_int]
    lib.acl_get_fd_np.restype = c.c_void_p
    lib.acl_get_entry.argtypes = [c.c_void_p, c.c_int, c.POINTER(c.c_void_p)]
    lib.acl_get_tag_type.argtypes = [c.c_void_p, c.POINTER(c.c_int)]
    lib.acl_free.argtypes = [c.c_void_p]
    acl = lib.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        require(c.get_errno() == errno.ENOENT, "cannot verify private storage ACL")
        return
    try:
        entry = c.c_void_p()
        cursor = 0  # ACL_FIRST_ENTRY
        while lib.acl_get_entry(acl, cursor, c.byref(entry)) == 0:
            tag = c.c_int()
            require(lib.acl_get_tag_type(entry, c.byref(tag)) == 0 and tag.value == 2,
                    "private storage has an extended ACL grant")  # ACL_EXTENDED_DENY
            cursor = -1  # ACL_NEXT_ENTRY
    finally:
        lib.acl_free(acl)


@contextlib.contextmanager
def checked_directory(path, *, create=False, private=True):
    absolute = path.absolute()
    # /var and /tmp on macOS are links in the root-owned filesystem. Expand
    # only these fixed aliases when their destinations are the system defaults.
    parts = list(absolute.parts[1:])
    if sys.platform == "darwin" and parts and parts[0] in ("tmp", "var"):
        alias = Path("/") / parts[0]
        if alias.is_symlink() and os.readlink(alias) == "private/" + parts[0]:
            parts.insert(0, "private")
    require(parts and ".." not in parts, "invalid private datadir")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with contextlib.ExitStack() as opened:
        fd = os.open("/", flags)
        opened.callback(os.close, fd)
        for name in parts:
            ancestor = os.fstat(fd)
            require(ancestor.st_uid in (0, os.geteuid()) and
                    (not ancestor.st_mode & 0o022 or ancestor.st_mode & stat.S_ISVTX),
                    "unsafe private datadir ancestor")
            no_extended_grants(fd)
            try:
                child = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(name, flags, dir_fd=fd)
            opened.callback(os.close, child)
            fd = child
        info = os.fstat(fd)
        if private:
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "datadir must be operator-owned and mode 0700")
        else:
            require(info.st_uid in (0, os.geteuid()) and
                    (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                    "unsafe witness destination parent")
        no_extended_grants(fd)
        # SQLite and exec take paths. Anchor their relative paths to this
        # opened directory, including if an ancestor is renamed afterward.
        previous = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        opened.callback(os.close, previous)
        os.fchdir(fd)
        opened.callback(os.fchdir, previous)
        yield


def retained(name, flags=os.O_RDONLY, mode=0o600, allowed_modes=None):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
                info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in (allowed_modes or (mode,)),
                "unsafe retained private storage file: " + name)
        no_extended_grants(fd)
        return os.fdopen(fd, "rb+" if flags & os.O_RDWR else "rb")
    except BaseException:
        os.close(fd)
        raise


class Native:
    def __init__(self, path, *options):
        self.child = subprocess.Popen([path, *options], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def call(self, **message):
        self.child.stdin.write(canonical(message).encode() + b"\n")
        self.child.stdin.flush()
        line = self.child.stdout.readline(2049)
        if not line.endswith(b"\n") or len(line) > 2048:
            raise RuntimeError("invalid native executor response")
        try:
            value = parse(line)
        except Invalid as err:
            raise RuntimeError("corrupt native response") from err
        if not value.get("ok"):
            raise Invalid(str(value.get("error", "native execution failed")))
        return value

    def close(self):
        self.child.terminate()
        self.child.wait()


class Node:
    def __init__(self, db, native, genesis):
        self.db, self.native = db, native
        self.identity = {k: genesis[k] for k in ("profile", "chain_id", "guest_sha256", "native_sha256")}
        self.identity["genesis_hash"] = "0x" + hashlib.sha256(canonical(genesis).encode()).hexdigest()
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA fullfsync=ON")
        db.execute("PRAGMA journal_mode=DELETE")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "damaged private ledger database")
        db.execute("CREATE TABLE IF NOT EXISTS chain (id INTEGER PRIMARY KEY CHECK(id=1), genesis TEXT NOT NULL, height INTEGER NOT NULL, root TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, txid TEXT NOT NULL UNIQUE, raw TEXT NOT NULL UNIQUE, receipt TEXT NOT NULL)")
        row = db.execute("SELECT genesis,height,root FROM chain WHERE id=1").fetchone()
        if row:
            require(row[0] == canonical(genesis), "stored genesis or executable identity differs")
        initial = native.call(op="init", sender=genesis["sender"], balance=genesis["balance"], chain_id=31337)
        self.height, self.root = 0, hexstr(initial["root"], 32)
        for height, txid, raw, stored in db.execute("SELECT height,txid,raw,receipt FROM blocks ORDER BY height"):
            require(row and height == self.height + 1 and height <= MAX_HEIGHT, "invalid journal height")
            self.check_raw(raw)
            receipt = self.execute(raw)
            require(receipt["transaction_id"] == txid and canonical(receipt) == stored, "journal replay mismatch")
            self.height, self.root = height, receipt["root"]
        if row:
            require((self.height, self.root) == row[1:], "journal tip mismatch")
        else:
            with db:
                db.execute("INSERT INTO chain VALUES(1,?,?,?)", (canonical(genesis), 0, self.root))

    @staticmethod
    def check_raw(raw):
        require(isinstance(raw, str) and 4 <= len(raw) <= 16386 and len(raw) % 2 == 0 and
                re.fullmatch("0x06[0-9a-f]*", raw), "invalid native payment frame", BadParams)

    def execute(self, raw):
        response = self.native.call(op="submit", parent=self.root, raw=raw)
        if (response["height"] != self.height + 1 or response["chain_id"] != 31337
                or type(response["action_success"]) is not bool):
            raise RuntimeError("native result does not extend journal")
        return {**response, **self.identity, "parent": self.root}

    def request(self, method, params):
        if method == "zks_getPrivatePaymentProfile":
            exact(params, ())
            return {**self.identity, "root": self.root, "height": self.height}
        if method == "zks_getPrivatePaymentAccount":
            exact(params, ("address",))
            return {**self.native.call(op="snapshot", address=hexstr(params["address"], 20)), **self.identity}
        if method == "zks_getPrivatePaymentReceipt":
            exact(params, ("transaction_id",))
            row = self.db.execute("SELECT receipt FROM blocks WHERE txid=?", (hexstr(params["transaction_id"], 32),)).fetchone()
            return parse(row[0]) if row else None
        require(method == "zks_sendPrivatePayment", "unknown method", UnknownMethod)
        exact(params, ("parent", "raw"))
        raw, parent = params["raw"], hexstr(params["parent"], 32)
        self.check_raw(raw)
        row = self.db.execute("SELECT receipt FROM blocks WHERE raw=?", (raw,)).fetchone()
        if row:
            return parse(row[0])
        require(parent == self.root, "stale parent")
        require(self.height < MAX_HEIGHT, "private chain block limit reached")
        result = self.execute(raw)
        with self.db:
            self.db.execute("INSERT INTO blocks VALUES(?,?,?,?)", (result["height"], result["transaction_id"], raw, canonical(result)))
            self.db.execute("UPDATE chain SET height=?,root=? WHERE id=1", (result["height"], result["root"]))
        self.height, self.root = result["height"], result["root"]
        return result


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(4)
        self.nonce = None
        # Socket timeouts apply to individual reads. Bound the whole exchange so
        # a partial request cannot monopolize this serialized ledger.
        self.deadline = threading.Timer(4, self.expire)
        self.deadline.daemon = True
        self.deadline.start()

    def expire(self):
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def finish(self):
        self.deadline.cancel()
        super().finish()

    def allowed(self):
        return (self.path == "/" and len(self.headers.get_all("Host") or []) == 1 and
                self.headers["Host"] in self.server.authorities and
                ("Origin" not in self.headers or self.headers.get_all("Origin") == [self.server.origin]))

    def mac(self, direction, nonce, data):
        return hmac.digest(self.server.key, f"{direction}\n{nonce}\n".encode() + data, "sha256").hex()

    def respond(self, status, value=None):
        body = b"" if value is None else canonical(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.nonce:
            self.send_header("X-Zks-Auth", self.mac("response", self.nonce, body))
        if self.server.origin and self.headers.get("Origin") == self.server.origin:
            self.send_header("Access-Control-Allow-Origin", self.server.origin)
            self.send_header("Access-Control-Allow-Methods", "POST")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Zks-Nonce, X-Zks-Auth")
            self.send_header("Access-Control-Expose-Headers", "X-Zks-Auth")
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.respond(204 if self.allowed() else 403)

    def do_POST(self):
        if not self.allowed():
            return self.respond(403)
        lengths = self.headers.get_all("Content-Length") or []
        if (self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers or
                len(lengths) != 1 or not re.fullmatch(r"[1-9][0-9]{0,4}", lengths[0]) or int(lengths[0]) > 18000):
            return self.respond(400)
        data = self.rfile.read(int(lengths[0]))
        if len(data) != int(lengths[0]):
            return self.respond(400)
        nonces, tags = self.headers.get_all("X-Zks-Nonce") or [], self.headers.get_all("X-Zks-Auth") or []
        if (len(nonces) != 1 or not re.fullmatch("[0-9a-f]{64}", nonces[0]) or len(tags) != 1 or
                not re.fullmatch("[0-9a-f]{64}", tags[0]) or
                not hmac.compare_digest(self.mac("request", nonces[0], data), tags[0])):
            return self.respond(403)
        self.nonce = nonces[0]
        request_id = None
        try:
            q = parse(data)
            if isinstance(q, dict) and "params" not in q:
                q["params"] = {}
            exact(q, ("jsonrpc", "id", "method", "params"), BadEnvelope)
            require(q["jsonrpc"] == "2.0" and type(q["id"]) in (str, int) and isinstance(q["method"], str),
                    "invalid RPC envelope", BadEnvelope)
            request_id = q["id"]
            response = {"result": self.server.node.request(q["method"], q["params"])}
        except Invalid as err:
            response = {"error": {"code": err.code, "message": str(err)}}
        except Exception as err:
            # Native execution precedes disk commit. Restart and replay if that
            # commit fails so no client can observe uncommitted in-memory state.
            self.server.fatal = err
            response = {"error": {"code": -32603, "message": "node requires recovery"}}
        self.respond(200, {"jsonrpc": "2.0", "id": request_id, **response})

    def log_message(self, *args):
        pass


def export_witness(db, genesis, height, destination):
    import ctypes as c

    require(not os.path.lexists(destination), "witness destination already exists")
    with tempfile.TemporaryDirectory(prefix=".private-payment-export-", dir=destination.parent) as temporary:
        stage = Path(temporary) / "output"
        stage.mkdir(mode=0o700)
        with contextlib.closing(Native("./payment-ledger", "--export-witness-height", str(height),
                                       "--export-witness-dir", str(stage))) as native:
            node = Node(db, native, genesis)
        require(height <= node.height, "requested height is not committed")
        receipt = parse(db.execute("SELECT receipt FROM blocks WHERE height=?", (height,)).fetchone()[0])
        require({f.name for f in stage.iterdir()} == {"statement.json", "witness.u32le"},
                "incomplete native witness export")
        for name in ("statement.json", "witness.u32le"):
            st = (stage / name).lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1,
                    "invalid native witness file")
        length = (stage / "witness.u32le").stat().st_size
        require(length > 0 and length % 4 == 0, "invalid native witness length")
        statement = parse((stage / "statement.json").read_bytes())
        fields = ("chain_id", "height", "root", "transaction_id", "action_success",
                  "execution_gas", "state_gas", "fee_burned", "tip")
        require(type(statement.get("schema")) is int and statement["schema"] == 1 and
                statement.get("parent_root") == receipt["parent"] and
                all(canonical(statement.get(key)) == canonical(receipt[key]) for key in fields),
                "native witness and journal receipt differ")
        hexstr(statement.get("public_input"), 32)
        # POSIX rename can silently replace an empty directory. Publish the two
        # checked files together while refusing a competing destination.
        lib = c.CDLL(None, use_errno=True)
        src, dst = os.fsencode(stage), os.fsencode(destination)
        if sys.platform == "darwin":
            result = lib.renameatx_np(-2, src, -2, dst, 4)  # AT_FDCWD, RENAME_EXCL
        elif sys.platform.startswith("linux"):
            result = lib.renameat2(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
        else:
            raise Invalid("atomic witness export requires Linux or macOS")
        if result:
            raise OSError(c.get_errno(), "cannot publish witness directory")
    print(canonical({"height": height, "public_input": statement["public_input"],
                     "transaction_id": receipt["transaction_id"]}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("datadir", "genesis", "guest", "native"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--auth-key", type=Path)
    parser.add_argument("--export-witness-height", type=int)
    parser.add_argument("--export-witness-dir", type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--allow-origin", help="single trusted browser origin (optional)")
    args = parser.parse_args()
    os.umask(0o077)
    if args.allow_origin:
        uri = urllib.parse.urlsplit(args.allow_origin)
        require(uri.scheme in ("https", "chrome-extension", "moz-extension") and uri.netloc
                and not uri.username and not uri.password and args.allow_origin == f"{uri.scheme}://{uri.netloc}", "invalid origin")
    exporting = args.export_witness_height is not None
    require(exporting == (args.export_witness_dir is not None), "specify witness height and directory together")
    if exporting:
        require(1 <= args.export_witness_height <= MAX_HEIGHT and not args.allow_origin and not args.port,
                "invalid offline witness export")
        destination = args.export_witness_dir.absolute()
        require(destination.name not in ("", ".", ".."), "invalid witness destination")
        with checked_directory(destination.parent, private=False):
            destination = Path.cwd() / destination.name
    else:
        require(args.auth_key is not None, "serve mode requires a pairing key")
        key_path = args.auth_key.absolute()
        with checked_directory(key_path.parent, private=False), retained(
                key_path.name, allowed_modes=(0o400, 0o600)) as key_file:
            encoded = key_file.read(67)
        require(re.fullmatch(b"[0-9a-f]{64}\n?", encoded), "invalid pairing key")
        auth = bytes.fromhex(encoded.decode())
    genesis = profile(args)
    native_source = args.native.absolute()
    with checked_directory(args.datadir, create=not exporting), retained(
            "writer.lock", os.O_RDWR if exporting else os.O_CREAT | os.O_RDWR) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for sidecar in ("chain.sqlite-journal", "chain.sqlite-wal", "chain.sqlite-shm"):
            with contextlib.suppress(FileNotFoundError):
                retained(sidecar).close()
        with contextlib.suppress(FileNotFoundError):
            retained("payment-ledger.next", allowed_modes=(0o600, 0o700)).close()
            if not exporting:
                os.unlink("payment-ledger.next")
        require(digest(native_source) == genesis["native_sha256"], "native digest mismatch")
        try:
            executable = retained("payment-ledger", mode=0o700)
        except FileNotFoundError:
            if exporting:
                raise
            with retained("payment-ledger.next", os.O_CREAT | os.O_EXCL | os.O_RDWR) as stage:
                with native_source.open("rb") as source:
                    shutil.copyfileobj(source, stage)
                stage.flush()
                stage.seek(0)
                require("0x" + hashlib.file_digest(stage, "sha256").hexdigest() == genesis["native_sha256"],
                        "native digest mismatch")
                os.fchmod(stage.fileno(), 0o700)
                os.rename("payment-ledger.next", "payment-ledger")
            executable = retained("payment-ledger", mode=0o700)
        with executable:
            require("0x" + hashlib.file_digest(executable, "sha256").hexdigest() == genesis["native_sha256"],
                    "retained native digest mismatch")
        if exporting:
            retained("chain.sqlite").close()
            with contextlib.closing(sqlite3.connect("file:chain.sqlite?mode=ro", uri=True)) as db:
                export_witness(db, genesis, args.export_witness_height, destination)
            return
        retained("chain.sqlite", os.O_CREAT | os.O_RDWR).close()
        with contextlib.closing(sqlite3.connect("chain.sqlite")) as db, contextlib.closing(Native("./payment-ledger")) as native:
            node = Node(db, native, genesis)
            with http.server.HTTPServer(("127.0.0.1", args.port), Handler) as server:
                server.node, server.origin, server.fatal, server.key = node, args.allow_origin, None, auth
                server.authority = "127.0.0.1:" + str(server.server_port)
                server.authorities = {server.authority}
                if server.server_port == 80:
                    server.authorities.add("127.0.0.1")
                print(canonical({"url": "http://" + server.authority + "/", **node.identity}), flush=True)
                while server.fatal is None:
                    server.handle_request()
                raise RuntimeError("private payment node stopped") from server.fatal


if __name__ == "__main__":
    main()
