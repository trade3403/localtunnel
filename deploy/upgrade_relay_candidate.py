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
from relay_maintenance_journal import begin, advance, sync_dir, read, TERMINAL
from relay_maintenance_lock import maintenance_lock
from switch_relay_candidate import offline, switch_locked
from candidate_stage_lock import stage_lock

def context(root,unit):
    if os.geteuid()!=0 or not re.fullmatch(r"localtunnel-relay(?:-[a-z0-9]+)?\.service",unit):
        raise ValueError("invalid maintenance context")
    root=Path(os.path.abspath(root))
    private_dir(root)
    return root

def stop_mask(unit):
    systemctl("stop",unit)
    systemctl("mask",unit)
    systemctl("daemon-reload")
    # Failed ExecStart may leave the unit in failed state even after stop.
    # Clear only that state while masked, then switch() independently
    # requires inactive, zero PIDs and an empty visible cgroup.
    if systemctl("show","-p","ActiveState","--value",unit)=="failed":
        systemctl("reset-failed",unit)

def start(unit):
    systemctl("unmask",unit)
    systemctl("daemon-reload")
    # An inactive, unreferenced unit can be garbage-collected after unmask.
    # Only reset a genuinely failed unit; require its definition to load.
    if systemctl("show","-p","LoadState","--value",unit)!="loaded":
        raise ValueError("relay unit definition not loaded")
    if systemctl("show","-p","ActiveState","--value",unit)=="failed":
        systemctl("reset-failed",unit)
    systemctl("start",unit)
def upgrade(root,old,new,unit,healthy):
    root=context(root,unit)
    with maintenance_lock(root):
        for sha in (old,new):
            verify(root,"relay",sha)
        if old==new or not (root/"relay-current").is_symlink() or os.readlink(root/"relay-current")!="relay-"+old:
            raise ValueError("unexpected current version")
        if systemctl("show","-p","ActiveState","--value",unit)!="active":
            raise ValueError("expected running service")
        record=begin(root,old,new,unit)
        advance(root,record,"stopping")
        stop_mask(unit)
        advance(root,record,"switching")
        switch(root,old,new,unit)
        sync_dir(root)
        try:
            advance(root,record,"starting")
            start(unit)
            if not healthy(new):
                raise RuntimeError("new version unhealthy")
            advance(root,record,"committed")
            return True
        except Exception:
            advance(root,record,"rolling_back")
            stop_mask(unit)
            switch(root,new,old,unit)
            sync_dir(root)
            try:
                advance(root,record,"restoring")
                start(unit)
                if not healthy(old):
                    raise RuntimeError("rollback unhealthy")
            except Exception:
                stop_mask(unit)
                raise
            advance(root,record,"rolled_back")
            return False

def recover(root,unit,healthy):
    """Operator-invoked rollback of incomplete intent; never auto-resume upgrade."""
    root=context(root,unit)
    with maintenance_lock(root):
        record=read(root)
        if not record or record["phase"] in TERMINAL or record["unit"]!=unit:
            raise ValueError("no matching incomplete maintenance")
        old,new=record["old"],record["new"]
        for sha in (old,new):
            verify(root,"relay",sha)
        current=root/"relay-current"
        if not current.is_symlink() or os.readlink(current) not in ("relay-"+old,"relay-"+new):
            raise ValueError("unexpected recovery pointer")
        with stage_lock(root):
            # Only a link matching the recorded transition can be residue
            # from our interrupted switch. No arbitrary cleanup.
            pending=root/"relay-switch-pending"
            if os.path.lexists(pending):
                target = "relay-"+(new if record["phase"]=="switching" else old)
                if (record["phase"] not in ("switching","rolling_back")
                        or not pending.is_symlink() or pending.lstat().st_uid!=os.geteuid()
                        or os.readlink(pending)!=target
                        or os.readlink(current)==target):
                    raise ValueError("unexpected pending pointer")
            stop_mask(unit)
            offline(unit)
            if os.path.lexists(pending):
                pending.unlink()
                sync_dir(root)
            advance(root,record,"rolling_back")
            if os.readlink(current)=="relay-"+new:
                switch_locked(root,new,old,unit)
            sync_dir(root)
        try:
            advance(root,record,"restoring")
            start(unit)
            if not healthy(old):
                raise RuntimeError("recovered version unhealthy")
        except Exception:
            stop_mask(unit)
            raise
        advance(root,record,"rolled_back")
        return False
