"""Stage an unsigned Linux candidate into an operator-owned private version store.

No service activation, migration or production authorization is performed.
The expected archive digest must come from an independent trusted channel.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tarfile
import tempfile
from candidate_stage_lock import stage_lock

LIMIT = 128 * 1024 * 1024
TOTAL = 512 * 1024 * 1024
REQUIRED = {
    "center": {"bin/localtunnel-server", "bin/localtunnel", "admin/index.html",
               "examples/relay-control-nginx.conf.example", "docs/v1.0.md"},
    "relay": {"bin/localtunnel-relay", "docs/v1.0.md"},
}

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def allowed(role, name):
    p = PurePosixPath(name)
    if p.is_absolute() or str(p) != name or not all(
            x not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]+", x) for x in p.parts):
        return False
    return name == "manifest.json" or name in REQUIRED[role] or (
        role == "center" and name.startswith("admin/"))

def private_dir(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise ValueError("unsafe version store")
    # Reject symlinked or untrusted writable ancestors (sticky /tmp is allowed).
    for parent in path.parents:
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()):
            raise ValueError("unsafe store ancestor")
        if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
            raise ValueError("writable store ancestor")

def read_archive(path, expected):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= TOTAL:
            raise ValueError("invalid archive")
        data = f.read(TOTAL + 1)
    if len(data) > TOTAL or sha256(data) != expected:
        raise ValueError("archive digest mismatch")
    return data

def stage(archive, root, role, commit, expected):
    if role not in REQUIRED or not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid role or digest")
    root = Path(os.path.abspath(root))
    private_dir(root)
    data = read_archive(archive, expected)
    destination = root / (role + "-" + commit)
    # Serialize cooperating installers; never overwrite an existing version.
    with stage_lock(root):
        return stage_locked(data, root, role, commit, destination)

def stage_locked(data, root, role, commit, destination):
    work = None
    try:
        if os.path.lexists(destination):
            raise FileExistsError("version already staged")
        work = Path(tempfile.mkdtemp(prefix=".stage-", dir=root))
        seen = {}
        total = 0
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar:
                name = member.name
                total += member.size
                mode = 0o755 if name.startswith("bin/") else 0o644
                if (not member.isfile() or not allowed(role, name) or name in seen
                        or not 0 < member.size <= LIMIT or total > TOTAL
                        or len(seen) >= 4096 or member.mode != mode):
                    raise ValueError("unexpected archive member")
                stream = tar.extractfile(member)
                content = stream.read()
                if len(content) != member.size:
                    raise ValueError("short archive member")
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as f:
                    f.write(content)
                path.chmod(mode)
                seen[name] = dict(path=name, size=len(content), mode=mode, sha256=sha256(content))
        if not REQUIRED[role] | {"manifest.json"} <= seen.keys():
            raise ValueError("incomplete package")
        if role == "center" and not any(n.startswith("admin/assets/") and n.endswith(".js") for n in seen):
            raise ValueError("missing web assets")
        manifest = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
        seen.pop("manifest.json")
        expected_manifest = dict(schema=1, product="LocalTunnel", version_channel="v1.0-development",
                                 target="linux-x86_64", source_commit=commit, role=role,
                                 unsigned_candidate=True, production_ready=False,
                                 files=[seen[n] for n in sorted(seen)])
        if manifest != expected_manifest:
            raise ValueError("manifest mismatch")
        work.rename(destination)
        work = None
        return destination
    finally:
        if work is not None:
            shutil.rmtree(work)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("root", type=Path)
    parser.add_argument("role", choices=REQUIRED)
    parser.add_argument("commit")
    parser.add_argument("sha256")
    args = parser.parse_args()
    print(stage(args.archive, args.root, args.role, args.commit, args.sha256))

if __name__ == "__main__":
    main()
