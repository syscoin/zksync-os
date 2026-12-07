#!/usr/bin/env python3
"""Node restart and receipt checks using the signed fixtures of the private OS profile."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import urllib.parse

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "api/tests/fixtures"
SENDER = "0xad690fcfc8b240fbb97c469b1fdfe1eb4aa01d8f"
BIRTH_ID = "0x40c9e471f70eca589e682e46e6bbbdfd6f6b667047f995ba9daaa710ea641c10"


def digest(path):
    with path.open("rb") as f:
        return "0x" + hashlib.file_digest(f, "sha256").hexdigest()


@contextlib.contextmanager
def running(args):
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            line = process.stdout.readline()
            assert line, process.stderr.read().decode()
            yield json.loads(line)["url"]
        finally:
            process.terminate()
            process.wait(timeout=5)


def rpc(url, key, method, params, *, error=False):
    nonce = secrets.token_hex(32)
    data = json.dumps(dict(jsonrpc="2.0", id=1, method="zks_" + method, params=params)).encode()
    def tag(kind, body):
        return hmac.digest(key, f"{kind}\n{nonce}\n".encode() + body, "sha256").hex()
    headers = {"Content-Type": "application/json", "X-Zks-Nonce": nonce, "X-Zks-Auth": tag("request", data)}
    with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=10) as reply:
        body = reply.read()
        assert hmac.compare_digest(reply.headers["X-Zks-Auth"], tag("response", body))
    message = json.loads(body)
    assert ("error" in message) == error, message
    return message["error" if error else "result"]


def startup_fails(args, message):
    result = subprocess.run(args, capture_output=True, timeout=10)
    assert result.returncode != 0 and message in result.stderr.decode(), result.stderr


def reject_unsafe_storage(args, path):
    data = path / "data"
    data.mkdir(mode=0o700)
    data.chmod(0o770)
    startup_fails(args, "mode 0700")
    data.chmod(0o700)
    alias = path / "alias"
    alias.symlink_to(data, target_is_directory=True)
    for directory in (alias, alias / "nested"):
        refused = subprocess.run([*args[:-1], str(directory)], capture_output=True, timeout=10)
        assert refused.returncode != 0 and not (data / "nested").exists()
    alias.unlink()
    sentinel = path / "outside"
    sentinel.write_bytes(b"external operator data")
    sentinel.chmod(0o600)
    for name in ("writer.lock", "payment-ledger", "payment-ledger.next", "chain.sqlite",
                 "chain.sqlite-journal", "chain.sqlite-wal", "chain.sqlite-shm"):
        retained = data / name
        retained.symlink_to(sentinel)
        refused = subprocess.run(args, capture_output=True, timeout=10)
        assert refused.returncode != 0 and retained.is_symlink() and sentinel.read_bytes() == b"external operator data"
        retained.unlink()
    hardlink = data / "chain.sqlite"
    os.link(sentinel, hardlink)
    startup_fails(args, "unsafe retained")
    hardlink.unlink()


def exercise(native, guest, balance, success):
    birth, following = ["0x" + (FIXTURES / f"shrincs-metered-{i}.hex").read_text().strip() for i in range(2)]
    key = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        genesis = dict(profile="shrincs-private-v1", chain_id=31337, network_salt="0x" + secrets.token_hex(32),
                       sender=SENDER, balance=balance, native_sha256=digest(native), guest_sha256=digest(guest))
        genesis_file = path / "genesis.json"
        genesis_file.write_text(json.dumps(genesis))
        pairing = path / "pairing.key"
        pairing.write_text(key.hex())
        pairing.chmod(0o600)
        args = [sys.executable, str(HERE / "private-payment-node.py"), "--native", str(native), "--guest", str(guest),
                "--auth-key", str(pairing), "--genesis", str(genesis_file), "--datadir", str(path / "data")]
        if success:
            reject_unsafe_storage(args, path)
            alias = path / "pairing-alias"
            key_args = [str(alias) if v == str(pairing) else v for v in args]
            alias.symlink_to(pairing)
            refused = subprocess.run(key_args, capture_output=True, timeout=10)
            assert refused.returncode != 0
            alias.unlink()
            os.link(pairing, alias)
            startup_fails(key_args, "unsafe retained")
            alias.unlink()
            os.mkfifo(alias, 0o600)
            startup_fails(key_args, "unsafe retained")
            alias.unlink()
            pairing.chmod(0o640)
            startup_fails(args, "unsafe retained")
            pairing.chmod(0o400)
            if sys.platform == "darwin":
                subprocess.run(["chmod", "+a", "everyone allow read", str(pairing)], check=True)
                startup_fails(args, "extended ACL grant")
                subprocess.run(["chmod", "-N", str(pairing)], check=True)
        with running(args) as url:
            startup_fails(args, "BlockingIOError")
            tip = rpc(url, key, "getPrivatePaymentProfile", {})
            assert tip["height"] == 0
            assert rpc(url, key, "unknown", {}, error=True)["code"] == -32601
            assert rpc(url, key, "getPrivatePaymentAccount", {}, error=True)["code"] == -32602
            if success:
                with socket.create_connection(("127.0.0.1", urllib.parse.urlsplit(url).port), timeout=7) as idle:
                    assert idle.recv(1) == b""
                assert rpc(url, key, "getPrivatePaymentProfile", {}) == tip
            req = dict(raw=birth, parent=tip["root"])
            assert rpc(url, key, "getPrivatePaymentReceipt", {"transaction_id": BIRTH_ID}) is None
            rpc(url, key, "sendPrivatePayment", dict(req, raw="0x0600"), error=True)
            assert rpc(url, key, "getPrivatePaymentProfile", {}) == tip
            try:
                rpc(url, secrets.token_bytes(32), "getPrivatePaymentProfile", {})
            except urllib.error.HTTPError as err:
                assert err.code == 403
            else:
                raise AssertionError("accepted unpaired request")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                receipts = list(pool.map(lambda _: rpc(url, key, "sendPrivatePayment", req), range(2)))
            first = receipts[0]
            assert first == receipts[1] and first["height"] == 1 and first["action_success"] is success
            assert first["transaction_id"] == BIRTH_ID and first["root"] != tip["root"]
            expected = first
            if success:
                rpc(url, key, "sendPrivatePayment", dict(req, raw=following), error=True)
                expected = rpc(url, key, "sendPrivatePayment", {"raw": following, "parent": first["root"]})
                assert expected["height"] == 2 and expected["action_success"]
            account = rpc(url, key, "getPrivatePaymentAccount", {"address": SENDER})
            assert account["nonce"] == expected["height"] and account["commitment"]
        with running(args) as url:
            assert rpc(url, key, "getPrivatePaymentReceipt", {"transaction_id": expected["transaction_id"]}) == expected
            assert rpc(url, key, "sendPrivatePayment", req) == first
            assert rpc(url, key, "getPrivatePaymentAccount", {"address": SENDER}) == account
        def export(height, name):
            output = path / name
            cmd = [*args, "--export-witness-height", str(height), "--export-witness-dir", str(output)]
            return output, cmd

        for height, receipt in sorted({1: first, expected["height"]: expected}.items()):
            output, command = export(height, "witness-" + str(height))
            subprocess.run(command, capture_output=True, check=True, timeout=20)
            statement = json.loads((output / "statement.json").read_bytes())
            assert statement["parent_root"] == receipt["parent"]
            assert statement["root"] == receipt["root"] and statement["transaction_id"] == receipt["transaction_id"]
            assert statement["action_success"] is receipt["action_success"] and statement["height"] == height
            words = (output / "witness.u32le").read_bytes()
            assert words and len(words) % 4 == 0
            startup_fails(command, "destination already exists")
        missing, command = export(expected["height"] + 1, "missing")
        startup_fails(command, "not committed")
        assert not missing.exists()
        genesis_file.write_text(json.dumps(dict(genesis, network_salt="0x" + "11" * 32)))
        startup_fails(args, "stored genesis or executable identity differs")
        genesis_file.write_text(json.dumps(genesis))
        with sqlite3.connect(path / "data/chain.sqlite") as db:
            db.execute("UPDATE blocks SET receipt='{}' WHERE height=?", (expected["height"],))
        startup_fails(args, "journal replay mismatch")
        refused, command = export(1, "corrupt")
        startup_fails(command, "journal replay mismatch")
        assert not refused.exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--guest", type=Path, required=True)
    args = parser.parse_args()
    exercise(args.native, args.guest, "1000000000000000000", True)
    # Exactly the signed frame's maximum gas escrow leaves no funds for the transfer.
    exercise(args.native, args.guest, "1028897001028897", False)
    print("Native payment, reverted action and durable replay passed.")
