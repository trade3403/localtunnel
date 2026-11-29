"""Offline relay-only version switch. No service restart or database rollback.

Operator must stop and mask the dedicated relay service, drain allocations,
and verify all separate data-plane workers stopped before using this command.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
from candidate_stage_lock import stage_lock
from stage_candidate import private_dir
from select_candidate import verify

def systemctl(*args):
    return subprocess.check_output(["/usr/bin/systemctl", *args], text=True, timeout=20).strip()

def offline(unit):
    # Require the real system manager and persistent mask; never accept a
    # missing service as proof of quiescence.
    if not re.fullmatch(r"localtunnel-relay(?:-[a-z0-9]+)?\.service", unit):
        raise ValueError("invalid relay unit")
    if systemctl("show", "-p", "LoadState", "--value", unit) != "masked":
        raise ValueError("relay must be masked")
    if systemctl("show", "-p", "ActiveState", "--value", unit) != "inactive":
        raise ValueError("relay must be inactive")
    for prop in ("MainPID", "ControlPID"):
        if systemctl("show", "-p", prop, "--value", unit) != "0":
            raise ValueError("relay process still present")
    group = systemctl("show", "-p", "ControlGroup", "--value", unit)
    if group:
        if not group.startswith("/system.slice/") or ".." in group.split("/"):
            raise ValueError("unexpected cgroup")
        path = Path("/sys/fs/cgroup") / group.lstrip("/")
        if path.exists():
            events = dict(line.split() for line in (path/"cgroup.events").read_text().splitlines())
            if events.get("populated") != "0":
                raise ValueError("relay cgroup not empty")

def switch(root, old, new, unit):
    if os.geteuid() != 0:
        raise PermissionError("root required")
    if old == new or not all(re.fullmatch(r"[0-9a-f]{40}", s) for s in (old,new)):
        raise ValueError("invalid transition")
    root = Path(os.path.abspath(root))
    private_dir(root)
    with stage_lock(root):
        return switch_locked(root,old,new,unit)

def switch_locked(root,old,new,unit):
    pending = root/"relay-switch-pending"
    made = False
    try:
        current = root/"relay-current"
        if not current.is_symlink() or os.readlink(current) != "relay-"+old:
            raise ValueError("current version changed")
        for sha in (old,new):
            dest = verify(root,"relay",sha)
            if dest.stat().st_mode & 0o777 != 0o755:
                raise ValueError("version not published for execution")
        offline(unit)
        pending.symlink_to("relay-"+new)
        made = True
        offline(unit)
        os.replace(pending,current)
        made = False
        return current
    finally:
        if made:
            pending.unlink()

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("unit")
    p.add_argument("--drained-and-workers-stopped",action="store_true",required=True)
    args=p.parse_args()
    print(switch(args.root,args.old,args.new,args.unit))
