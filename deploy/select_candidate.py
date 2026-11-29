"""Select a staged development version without starting or stopping services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from candidate_stage_lock import stage_lock
from stage_candidate import private_dir, REQUIRED, allowed, LIMIT, TOTAL

def verify(root, role, commit):
    if role not in REQUIRED or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid version")
    dest = root / (role + "-" + commit)
    private_dir(dest)
    found = {}
    total = 0
    for directory, dirs, files in os.walk(dest, followlinks=False):
        for name in dirs:
            private_dir(Path(directory) / name)
        for name in files:
            path = Path(directory) / name
            rel = path.relative_to(dest).as_posix()
            mode = 0o755 if rel.startswith("bin/") else 0o644
            st = path.lstat()
            total += st.st_size
            if (not allowed(role, rel) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != mode
                    or not 0 < st.st_size <= LIMIT or total > TOTAL or len(found) >= 4096):
                raise ValueError("invalid staged file")
            found[rel] = dict(path=rel, size=st.st_size, mode=mode, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    if not REQUIRED[role] | {"manifest.json"} <= found.keys():
        raise ValueError("incomplete staged version")
    if role == "center" and not any(n.startswith("admin/assets/") and n.endswith(".js") for n in found):
        raise ValueError("missing web assets")
    manifest = json.loads((dest / "manifest.json").read_text())
    found.pop("manifest.json")
    if manifest != dict(schema=1, product="LocalTunnel", version_channel="v1.0-development",
                        target="linux-x86_64", source_commit=commit, role=role,
                        unsigned_candidate=True, production_ready=False,
                        files=[found[n] for n in sorted(found)]):
        raise ValueError("staged manifest mismatch")
    return dest

def select(root, role, commit):
    root = Path(os.path.abspath(root))
    private_dir(root)
    with stage_lock(root):
        return select_locked(root, role, commit)

def select_locked(root, role, commit):
    temp = None
    try:
        dest = verify(root, role, commit)
        current = root / (role + "-current")
        if os.path.lexists(current):
            if not current.is_symlink() or not re.fullmatch(role + r"-[0-9a-f]{40}", os.readlink(current)):
                raise ValueError("invalid current pointer")
            # Initial selection only; live switching requires a separate service transaction.
            if os.readlink(current) != dest.name:
                raise ValueError("version switch requires maintenance transaction")
            return current
        temp = root / (role + "-pending")
        if os.path.lexists(temp):
            temp = None
            raise ValueError("unexpected pending pointer")
        temp.symlink_to(dest.name, target_is_directory=True)
        os.replace(temp, current)
        temp = None
        return current
    finally:
        if temp is not None and temp.is_symlink():
            temp.unlink()

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("role", choices=REQUIRED)
    p.add_argument("commit")
    a = p.parse_args()
    print(select(a.root, a.role, a.commit))
