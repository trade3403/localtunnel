"""Publish an initial verified development version to a root-owned executable store."""
import argparse
import os
from pathlib import Path
from stage_candidate import stage, private_dir
from select_candidate import select

def publish(archive, root, role, commit, digest):
    if os.geteuid() != 0:
        raise PermissionError("root required")
    root = Path(os.path.abspath(root))
    private_dir(root)
    if root.stat().st_mode & 0o777 != 0o755:
        raise ValueError("execution store must be 0755")
    dest = stage(archive, root, role, commit, digest)
    # Staging is private until all files are verified. Only root can write.
    dest.chmod(0o755)
    return select(root, role, commit)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("root", type=Path)
    p.add_argument("role", choices=("center", "relay"))
    p.add_argument("commit")
    p.add_argument("digest")
    a = p.parse_args()
    print(publish(a.archive, a.root, a.role, a.commit, a.digest))
