"""Offline center pair registry. No service activation or database migration.

Trusted root operator must independently stop center and all data planes.
One root-owned pointer selects a version AND its private state directory.
The checked selector requires a masked inactive center; it never starts a service.
"""
import json
import os
from pathlib import Path
import re
import stat
import pwd
import subprocess
from switch_relay_candidate import systemctl
from candidate_stage_lock import stage_lock
from stage_candidate import private_dir
from select_candidate import verify

def pair_name(commit, generation):
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[0-9a-f]{32}", generation):
        raise ValueError("invalid pair identity")
    return "center-pair-"+commit+"-"+generation

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def read_pair(root, name, owner=None):
    if owner is None: owner=os.geteuid()
    if not re.fullmatch(r"center-pair-[0-9a-f]{40}-[0-9a-f]{32}",name):
        raise ValueError("invalid pair name")
    path=root/name
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o644 or not 0<st.st_size<=4096:
        raise ValueError("unsafe pair record")
    value=json.loads(path.read_text())
    if set(value)!={"commit","generation","state"} or pair_name(value["commit"],value["generation"])!=name:
        raise ValueError("invalid pair record")
    state=Path(value["state"])
    if not state.is_absolute() or state.name!="state-"+value["generation"] or str(state)!=str(state.resolve(strict=True)):
        raise ValueError("invalid state directory")
    st=state.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o700:
        raise ValueError("unsafe state directory")
    return value

def register(root, commit, generation, state):
    root=Path(os.path.abspath(root))
    private_dir(root)
    name=pair_name(commit,generation)
    state=Path(state)
    if not state.is_absolute() or state.name!="state-"+generation or str(state)!=str(state.resolve(strict=True)):
        raise ValueError("invalid state directory")
    st=state.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o700:
        raise ValueError("unsafe state directory")
    with stage_lock(root):
        verify(root,"center",commit)
        path=root/name
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
        os.fchmod(fd,0o644)
        with os.fdopen(fd,"w") as out:
            json.dump(dict(commit=commit,generation=generation,state=str(state)),out)
            out.flush()
            os.fsync(out.fileno())
        sync_dir(root)
    return name

def select_pair(root, expected, target, *, admission):
    root=Path(os.path.abspath(root))
    private_dir(root)
    with stage_lock(root):
        current=root/"center-pair-current"
        pending=root/"center-pair-pending"
        if os.path.lexists(pending):
            raise ValueError("unexpected pending pair")
        if os.path.lexists(current):
            if not current.is_symlink() or current.lstat().st_uid!=os.geteuid() or os.readlink(current)!=expected:
                raise ValueError("current pair changed")
            old=read_pair(root,expected)
            verify(root,"center",old["commit"])
        elif expected is not None:
            raise ValueError("missing current pair")
        new=read_pair(root,target)
        verify(root,"center",new["commit"])
        if expected is not None and old["state"]==new["state"]:
            raise ValueError("transition requires separate state")
        admission(old if expected is not None else None,new)
        pending.symlink_to(target)
        os.replace(pending,current)
        sync_dir(root)
        return new

def offline_center(unit):
    if os.geteuid()!=0 or not re.fullmatch(r"localtunnel-center(?:-[a-z0-9]+)?\.service",unit):
        raise ValueError("invalid center maintenance context")
    for prop,wanted in (("LoadState","masked"),("ActiveState","inactive"),("MainPID","0"),("ControlPID","0")):
        if systemctl("show","-p",prop,"--value",unit)!=wanted:
            raise ValueError("center not offline: "+prop)
    group=systemctl("show","-p","ControlGroup","--value",unit)
    if group:
        if not group.startswith("/system.slice/") or ".." in group.split("/"):
            raise ValueError("unexpected center cgroup")
        path=Path("/sys/fs/cgroup")/group.lstrip("/")
        if path.exists():
            events=dict(line.split() for line in (path/"cgroup.events").read_text().splitlines())
            if events.get("populated")!="0":
                raise ValueError("center cgroup not empty")

# Only the independently built, pinned historical development baseline
# lacks the dedicated read-only version-check command.
HISTORICAL_CENTER="5cb049edbb5fad5f8d223e18c3c4840e91c9e871"

def database_preflight(binary, state, commit, user=None):
    import tempfile
    prefix=[] if user is None else ["/usr/sbin/runuser","-u",user,"--"]
    def invoke(*args):
        subprocess.run(prefix+[str(binary),*map(str,args)],check=True,timeout=60,
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if commit!=HISTORICAL_CENTER:
        invoke("--check-db-version",state)
        return
    # The historical backup validates the exact migration ledger, schema,
    # integrity and foreign keys against its own embedded migrations.
    # Require an offline standalone source, never invoke normal startup.
    for suffix in ("-wal","-shm","-journal"):
        if os.path.lexists(state/("control.sqlite3"+suffix)):
            raise ValueError("historical database has sidecars")
    if os.path.lexists(state/"recovery-pending"):
        raise ValueError("recovery activation required")
    with tempfile.TemporaryDirectory(prefix="lt-historical-check-") as tmp:
        directory=Path(tmp)
        if user is not None:
            account=pwd.getpwnam(user)
            os.chown(directory,account.pw_uid,account.pw_gid)
        invoke("--backup-db",state,directory/"checked")
        result=directory/"checked"/"snapshot.sqlite3"
        if not result.is_file() or result.is_symlink():
            raise ValueError("missing historical validation snapshot")

def check_pair_database(root, pair, user):
    account=pwd.getpwnam(user)
    if account.pw_uid==0:
        raise ValueError("nonroot service user required")
    state=Path(pair["state"])
    if state.stat().st_uid!=account.pw_uid:
        raise ValueError("state owner mismatch")
    binary=verify(root,"center",pair["commit"])/"bin/localtunnel-server"
    database_preflight(binary,state,pair["commit"],user)
    if os.path.lexists(state/"recovery-pending"):
        raise ValueError("recovery activation required")

def select_offline(root, expected, target, unit, user, confirmation):
    if confirmation!="old_center_and_all_data_planes_stopped_leases_expired_ports_clean":
        raise ValueError("explicit offline confirmation required")
    root=Path(os.path.abspath(root))
    def admission(old,new):
        offline_center(unit)
        if old is not None:
            check_pair_database(root,old,user)
        check_pair_database(root,new,user)
        offline_center(unit)
    return select_pair(root,expected,target,admission=admission)

def launch_selected(root, port):
    """Run as the dedicated non-root service account; never auto-migrate."""
    if os.geteuid()==0 or not 1<=port<=65535:
        raise ValueError("invalid service identity or port")
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise ValueError("invalid version root")
    for path in (root,*root.parents):
        st=path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise ValueError("unsafe version path")
    pointer=root/"center-pair-current"
    if os.path.lexists(root/"center-pair-pending") or not pointer.is_symlink() or pointer.lstat().st_uid!=0:
        raise ValueError("invalid pair selection")
    pair=read_pair(root,os.readlink(pointer),owner=0)
    state=Path(pair["state"])
    if state.stat().st_uid!=os.geteuid() or os.path.lexists(state/"recovery-pending"):
        raise ValueError("state not admitted")
    for path in state.parents:
        st=path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise ValueError("unsafe state ancestry")
    version=root/("center-"+pair["commit"])
    binary=version/"bin/localtunnel-server"
    for path in (version,version/"bin"):
        st=path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise ValueError("unsafe executable directory")
    st=binary.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o755:
        raise ValueError("unsafe executable")
    database_preflight(binary,state,pair["commit"])
    os.execv(binary,[str(binary),str(state),str(port)])


def upgrade_center(root, old, new, unit, user, confirmation, healthy):
    """Development-only synchronous maintenance; no crash recovery yet.

    Trusted operator must keep ingress and all external data planes isolated
    throughout, including rollback, and serialize other installation commands.
    healthy(pair_name) must confirm the actual service identity and readiness.
    """
    from center_maintenance_journal import begin, advance
    from relay_maintenance_lock import maintenance_lock
    from upgrade_relay_candidate import stop_mask, start
    if (os.geteuid()!=0 or
            not re.fullmatch(r"localtunnel-center(?:-[a-z0-9]+)?\.service",unit) or
            confirmation!="old_center_and_all_data_planes_stopped_leases_expired_ports_clean"):
        raise ValueError("invalid center maintenance context")
    root=Path(os.path.abspath(root))
    private_dir(root)
    with maintenance_lock(root):
        current=root/"center-pair-current"
        if old==new or not current.is_symlink() or current.lstat().st_uid!=0 or os.readlink(current)!=old:
            raise ValueError("unexpected current pair")
        for name in (old,new):
            pair=read_pair(root,name)
            verify(root,"center",pair["commit"])
        if systemctl("show","-p","ActiveState","--value",unit)!="active" or not healthy(old):
            raise ValueError("expected healthy old service")
        record=begin(root,old,new,unit,user)
        advance(root,record,"stopping")
        stop_mask(unit)
        offline_center(unit)
        advance(root,record,"switching")
        # Selection errors leave the service stopped; do not guess pointer state.
        select_offline(root,old,new,unit,user,confirmation)
        advance(root,record,"starting")
        try:
            start(unit)
            if not healthy(new):
                raise RuntimeError("new center unhealthy")
        except Exception:
            advance(root,record,"rolling_back")
            stop_mask(unit)
            offline_center(unit)
            select_offline(root,new,old,unit,user,confirmation)
            advance(root,record,"restoring")
            try:
                start(unit)
                if not healthy(old):
                    raise RuntimeError("rollback center unhealthy")
            except Exception:
                stop_mask(unit)
                offline_center(unit)
                raise
            advance(root,record,"rolled_back")
            return False
        advance(root,record,"committed")
        return True


def recover_center(root, unit, user, confirmation, healthy):
    """Explicit operator recovery of an interrupted maintenance, never resume it.

    Ingress and external data planes must remain fenced by the operator.
    A terminal journal cannot authorize a second recovery.
    """
    from center_maintenance_journal import read, advance, TERMINAL
    from relay_maintenance_lock import maintenance_lock
    from upgrade_relay_candidate import stop_mask, start
    if (os.geteuid()!=0 or
            not re.fullmatch(r"localtunnel-center(?:-[a-z0-9]+)?\.service",unit) or
            confirmation!="old_center_and_all_data_planes_stopped_leases_expired_ports_clean"):
        raise ValueError("invalid center maintenance context")
    root=Path(os.path.abspath(root))
    private_dir(root)
    with maintenance_lock(root):
        record=read(root)
        if not record or record["phase"] in TERMINAL or record["unit"]!=unit or record["user"]!=user:
            raise ValueError("no matching incomplete center maintenance")
        old,new=record["old"],record["new"]
        for name in (old,new):
            pair=read_pair(root,name)
            verify(root,"center",pair["commit"])
        stop_mask(unit)
        offline_center(unit)
        with stage_lock(root):
            current=root/"center-pair-current"
            pending=root/"center-pair-pending"
            if not current.is_symlink() or current.lstat().st_uid!=0:
                raise ValueError("unsafe current pair")
            selected=os.readlink(current)
            allowed={"prepared":(old,), "stopping":(old,), "switching":(old,new),
                     "starting":(new,), "rolling_back":(old,new), "restoring":(old,)}
            if selected not in allowed[record["phase"]]:
                raise ValueError("current pair inconsistent with journal")
            if os.path.lexists(pending):
                target={"switching":new,"rolling_back":old}.get(record["phase"])
                if (target is None or not pending.is_symlink() or pending.lstat().st_uid!=0
                        or os.readlink(pending)!=target or selected==target):
                    raise ValueError("unexpected pending pair")
                pending.unlink()
                sync_dir(root)
            advance(root,record,"rolling_back")
        # The operator must serialize other installation commands, as for upgrade.
        if selected==new:
            select_offline(root,new,old,unit,user,confirmation)
        else:
            check_pair_database(root,read_pair(root,old),user)
        offline_center(unit)
        if not current.is_symlink() or current.lstat().st_uid!=0 or os.readlink(current)!=old:
            raise ValueError("recovered pair changed")
        advance(root,record,"restoring")
        try:
            start(unit)
            if not healthy(old):
                raise RuntimeError("recovered center unhealthy")
        except Exception:
            stop_mask(unit)
            offline_center(unit)
            raise
        advance(root,record,"rolled_back")
        return False

if __name__=="__main__":
    import sys
    if len(sys.argv)!=3:
        raise SystemExit("usage: center_pair.py <version-root> <port>")
    launch_selected(sys.argv[1],int(sys.argv[2]))
