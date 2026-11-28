"""Development relay maintenance transaction; caller supplies fresh authenticated health check.

Requires a dedicated unit, trusted root operator, drained allocations and stopped
external workers. No center migration, production authorization or crash recovery.
"""
import os
from pathlib import Path
import re
from switch_relay_candidate import switch, systemctl
from select_candidate import verify
from stage_candidate import private_dir
from relay_maintenance_journal import begin, advance, sync_dir

def upgrade(root, old, new, unit, healthy):
    if os.geteuid()!=0 or not re.fullmatch(r"localtunnel-relay(?:-[a-z0-9]+)?\.service",unit):
        raise ValueError("invalid maintenance context")
    root=Path(os.path.abspath(root))
    private_dir(root)
    lock=root/".maintenance-lock"
    lock.mkdir(mode=0o700)
    def stop_mask():
        systemctl("stop",unit)
        systemctl("mask",unit)
        systemctl("daemon-reload")
        # Failed ExecStart may leave the unit in failed state even after stop.
        # Clear only that state while masked, then switch() independently
        # requires inactive, zero PIDs and an empty visible cgroup.
        if systemctl("show","-p","ActiveState","--value",unit)=="failed":
            systemctl("reset-failed",unit)
    def start():
        systemctl("unmask",unit)
        systemctl("daemon-reload")
        # An inactive, unreferenced unit can be garbage-collected after unmask.
        # Only reset a genuinely failed unit; require its definition to load.
        if systemctl("show","-p","LoadState","--value",unit)!="loaded":
            raise ValueError("relay unit definition not loaded")
        if systemctl("show","-p","ActiveState","--value",unit)=="failed":
            systemctl("reset-failed",unit)
        systemctl("start",unit)
    try:
        for sha in (old,new):
            verify(root,"relay",sha)
        if old==new or not (root/"relay-current").is_symlink() or os.readlink(root/"relay-current")!="relay-"+old:
            raise ValueError("unexpected current version")
        if systemctl("show","-p","ActiveState","--value",unit)!="active":
            raise ValueError("expected running service")
        record=begin(root,old,new,unit)
        advance(root,record,"stopping")
        stop_mask()
        advance(root,record,"switching")
        switch(root,old,new,unit)
        sync_dir(root)
        try:
            advance(root,record,"starting")
            start()
            if not healthy(new):
                raise RuntimeError("new version unhealthy")
            advance(root,record,"committed")
            return True
        except Exception:
            advance(root,record,"rolling_back")
            stop_mask()
            switch(root,new,old,unit)
            sync_dir(root)
            try:
                advance(root,record,"restoring")
                start()
                if not healthy(old):
                    raise RuntimeError("rollback unhealthy")
            except Exception:
                stop_mask()
                raise
            advance(root,record,"rolled_back")
            return False
    finally:
        lock.rmdir()
