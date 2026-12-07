"""Materialize the tracked guest build inputs from immutable Git objects."""
from contextlib import contextmanager
from pathlib import Path
import subprocess
import tempfile


@contextmanager
def guest_source(repo):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo)

    if git("diff", "--name-only", "-z"):
        raise ValueError("stage tracked changes before building the guest")
    tree = git("write-tree").decode().strip()
    with tempfile.TemporaryDirectory(prefix="private-payment-source-") as temp:
        root = Path(temp).resolve()
        entries = git("ls-tree", "-rz", tree).split(b"\0")
        with subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
            for entry in filter(None, entries):
                meta, name = entry.split(b"\t", 1)
                mode, kind, oid = meta.split()
                if kind != b"blob" or mode not in (b"100644", b"100755"):
                    raise ValueError(f"unsupported source entry {name!r}")
                process.stdin.write(oid + b"\n")
                process.stdin.flush()
                got, kind, size = process.stdout.readline().split()
                if got != oid or kind != b"blob":
                    raise ValueError(f"unexpected source object {oid!r}")
                data = process.stdout.read(int(size))
                if len(data) != int(size) or process.stdout.read(1) != b"\n":
                    raise ValueError("truncated Git object")
                path = root / name.decode()
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                path.chmod(0o755 if mode == b"100755" else 0o644)
            process.stdin.close()
            if process.wait():
                raise RuntimeError("git cat-file failed")
        yield tree, root
