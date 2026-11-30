"""Build reproducible unsigned candidate archives from exact CI build outputs."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "linux-x86_64"
LIMIT = 128 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= LIMIT:
        raise ValueError("invalid package input")
    return path.read_bytes()


def valid_name(name):
    p = PurePosixPath(name)
    return (not p.is_absolute() and str(p) == name and
            all(part not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]+", part)
                for part in p.parts))


def collect():
    server = ROOT / "crates/server/target/release"
    dist = ROOT / "apps/admin/dist"
    center = {
        "bin/localtunnel-server": (regular(server / "localtunnel-server"), 0o755),
        "bin/localtunnel": (regular(ROOT / "target/release/localtunnel"), 0o755),
        "examples/relay-control-nginx.conf.example": (regular(ROOT / "deploy/relay-control-nginx.conf.example"), 0o644),
        "docs/v1.0.md": (regular(ROOT / "docs/v1.0.md"), 0o644),
    }
    if dist.is_symlink() or not dist.is_dir():
        raise ValueError("missing admin build")
    for path in sorted(dist.rglob("*")):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        name = "admin/" + path.relative_to(dist).as_posix()
        if not valid_name(name):
            raise ValueError("invalid admin asset name")
        center[name] = (regular(path), 0o644)
    if "admin/index.html" not in center or not any(n.startswith("admin/assets/") and n.endswith(".js") for n in center):
        raise ValueError("incomplete admin build")
    relay = {
        "bin/localtunnel-relay": (regular(server / "localtunnel-relay"), 0o755),
        "docs/v1.0.md": (regular(ROOT / "docs/v1.0.md"), 0o644),
    }
    return {"center": center, "relay": relay}


def build(role, sha, files):
    manifest = {
        "schema": 1, "product": "LocalTunnel", "version_channel": "v1.0-development",
        "target": TARGET, "source_commit": sha, "role": role,
        "unsigned_candidate": True, "production_ready": False,
        "files": [{"path": name, "sha256": digest(data), "size": len(data), "mode": mode}
                  for name, (data, mode) in sorted(files.items())],
    }
    entries = dict(files)
    entries["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2).encode() + b"\n", 0o644)
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, (data, mode) in sorted(entries.items()):
                if not valid_name(name):
                    raise ValueError("invalid package path")
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = mode
                info.mtime = info.uid = info.gid = 0
                tar.addfile(info, io.BytesIO(data))
    return out.getvalue(), entries


def verify_extract(archive, expected, directory):
    seen = set()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            if (not member.isfile() or not valid_name(member.name) or member.name in seen
                    or member.name not in expected):
                raise ValueError("unexpected archive member")
            data, mode = expected[member.name]
            if member.size != len(data) or member.mode != mode or member.uid != 0 or member.gid != 0 or member.mtime != 0:
                raise ValueError("invalid archive metadata")
            stream = tar.extractfile(member)
            if stream is None or stream.read() != data:
                raise ValueError("archive content mismatch")
            path = directory / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as handle:
                handle.write(data)
            path.chmod(mode)
            seen.add(member.name)
    if seen != set(expected):
        raise ValueError("incomplete archive")
    manifest = json.loads((directory / "manifest.json").read_text())
    for item in manifest["files"]:
        path = directory / item["path"]
        if digest(regular(path)) != item["sha256"] or path.stat().st_size != item["size"] or stat.S_IMODE(path.stat().st_mode) != item["mode"]:
            raise ValueError("manifest mismatch")


def main():
    if len(sys.argv) != 3 or platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("requires Linux x86_64 and source SHA/output path")
    sha = sys.argv[1]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid source commit")
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if actual != sha:
        raise ValueError("source commit mismatch")
    out = Path(sys.argv[2]).resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    sums = []
    with tempfile.TemporaryDirectory(prefix="lt-candidate-") as temp:
        temp = Path(temp)
        for role, files in collect().items():
            data, expected = build(role, sha, files)
            again, _ = build(role, sha, files)
            if data != again:
                raise ValueError("archive not deterministic")
            name = f"localtunnel-{role}-{TARGET}-{sha[:12]}-unsigned.tar.gz"
            archive = out / name
            archive.write_bytes(data)
            sums.append(f"{digest(archive.read_bytes())}  {name}")
            directory = temp / role
            directory.mkdir()
            verify_extract(archive, expected, directory)
        # Run existing real integration suites with the extracted binaries,
        # placing the verified relay beside the server only for this fixture.
        center = temp / "center/bin"
        relay = temp / "relay/bin/localtunnel-relay"
        (center / relay.name).hardlink_to(relay)
        for test, evidence in (("http_e2e.py", "packaged-http.json"),
                               ("relay_process_e2e.py", "packaged-relay.json")):
            path = out / evidence
            subprocess.run([sys.executable, str(ROOT / "crates/server/tests" / test),
                            str(center / "localtunnel-server"), str(path)],
                           cwd=temp, check=True, timeout=180)
            report = json.loads(path.read_text())
            if not report or any(value is not True for value in report.values()):
                raise ValueError("package integration evidence incomplete")
    (out / "SHA256SUMS").write_text("\n".join(sorted(sums)) + "\n", encoding="ascii")
    print("Unsigned development candidate packages verified; no release authorization.")


if __name__ == "__main__":
    main()
