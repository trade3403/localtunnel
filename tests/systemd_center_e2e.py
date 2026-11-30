"""Real systemd center lifecycle on a disposable Linux CI VM."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
from publish_candidate import publish
from center_pair import register, select_offline, upgrade_center, recover_center

def run(*args, **kw):
    return subprocess.check_output(args, text=True, timeout=30, **kw).strip()

def wait(predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.25)
    raise AssertionError("service condition timeout")

def main():
    if os.geteuid() != 0 or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise RuntimeError("requires root on disposable systemd VM")
    packages, sha, evidence = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    unit = "localtunnel-center-ci.service"
    state = "localtunnel-v10-ci"
    user = "ltv10ci"
    unit_path = Path("/run/systemd/system") / unit
    state_path = Path("/var/lib") / state
    if unit_path.exists() or state_path.exists() or subprocess.run(["id", user], capture_output=True).returncode == 0:
        raise RuntimeError("fixture collision")
    with tempfile.TemporaryDirectory(prefix="lt-service-", dir="/var/lib") as temp:
        root = Path(temp)
        root.chmod(0o755)
        store = root / "versions"
        store.mkdir(mode=0o755)
        for role in ("center", "relay"):
            archive = packages / f"localtunnel-{role}-linux-x86_64-{sha[:12]}-unsigned.tar.gz"
            publish(archive, store, role, sha, hashlib.sha256(archive.read_bytes()).hexdigest())
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        binary = store / "center-current/bin/localtunnel-server"
        created_user = False
        try:
            run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
            created_user = True
            template = (ROOT / "deploy/systemd/localtunnel-center.service.example").read_text()
            unit_path.write_text(template.replace("localtunnel-center", state)
                                 .replace("User="+state, "User="+user)
                                 .replace("Group="+state, "Group="+user)
                                 .replace("/opt/localtunnel/center-current/bin/localtunnel-server", str(binary))
                                 .replace(" 8080", " "+str(port)))
            run("systemctl", "daemon-reload")
            run("systemctl", "start", unit)
            def ready():
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=1) as response:
                        return response.read() == b"ready"
                except OSError:
                    return False
            def pid():
                return int(run("systemctl", "show", "-p", "MainPID", "--value", unit))
            wait(ready)
            first = pid()
            assert first > 1
            uid = int(run("id", "-u", user))
            assert (Path("/proc") / str(first)).stat().st_uid == uid
            assert state_path.stat().st_uid == uid and state_path.stat().st_mode & 0o777 == 0o700
            assert subprocess.run(["runuser", "-u", user, "--", "test", "-w", str(binary)]).returncode != 0
            assert subprocess.run(["runuser", "-u", user, "--", "test", "-x", str(store/"relay-current/bin/localtunnel-relay")]).returncode == 0
            os.kill(first, 9)
            wait(lambda: pid() not in (0, first) and ready())
            second = pid()
            run("systemctl", "restart", unit)
            wait(lambda: pid() not in (0, second) and ready())
            run("systemctl", "stop", unit)
            assert pid() == 0 and not ready()
            # Real candidate executable and two separate state generations.
            # Same binary version here: exercise state pairing, not a historical release.
            generations=("1"*32,"2"*32)
            dirs=[root/("state-"+g) for g in generations]
            for directory in dirs:
                directory.mkdir(mode=0o700)
                os.chown(directory,uid,int(run("id","-g",user)))
                run("runuser","-u",user,"--",str(binary),"--add-node",str(directory),"fixture")
            pairs=[register(store,sha,g,p) for g,p in zip(generations,dirs)]
            confirmation="old_center_and_all_data_planes_stopped_leases_expired_ports_clean"
            # The existing runtime unit is in /run; persistent mask in /etc
            # overrides it without deleting the fixture definition.
            run("systemctl","mask",unit)
            run("systemctl","daemon-reload")
            try:
                select_offline(store,None,pairs[0],unit,user,confirmation)
                marker=dirs[1]/"recovery-pending"
                marker.touch(mode=0o600)
                try:
                    select_offline(store,pairs[0],pairs[1],unit,user,confirmation)
                except ValueError as exc:
                    assert "activation" in str(exc)
                else:
                    raise AssertionError("pending recovery accepted")
                assert os.readlink(store/"center-pair-current")==pairs[0]
                marker.unlink()
                select_offline(store,pairs[0],pairs[1],unit,user,confirmation)
                assert os.readlink(store/"center-pair-current")==pairs[1]
            finally:
                run("systemctl","unmask",unit)
                run("systemctl","daemon-reload")
            # Install root-owned launcher and its local dependencies outside
            # the source checkout; execute under the existing nonroot account.
            import shutil
            scripts=root/"scripts"
            scripts.mkdir(mode=0o755)
            for name in ("center_pair.py","switch_relay_candidate.py","candidate_stage_lock.py","stage_candidate.py","select_candidate.py"):
                shutil.copyfile(ROOT/"deploy"/name,scripts/name)
                (scripts/name).chmod(0o644)
            original_unit=unit_path.read_text()
            lines=original_unit.splitlines()
            lines=[f"ExecStart=/usr/bin/python3 {scripts/'center_pair.py'} {store} {port}" if line.startswith("ExecStart=") else line for line in lines]
            lines.insert(lines.index("ProtectSystem=strict")+1,"ReadWritePaths="+" ".join(map(str,dirs)))
            unit_path.write_text("\n".join(lines)+"\n")
            run("systemctl","daemon-reload")
            run("systemctl","start",unit)
            wait(ready)
            actual=(Path("/proc")/str(pid())/"cmdline").read_bytes().split(b"\x00")
            assert str(dirs[1]).encode() in actual and str(dirs[0]).encode() not in actual
            run("systemctl","stop",unit)
            run("systemctl","mask",unit)
            run("systemctl","daemon-reload")
            try:
                select_offline(store,pairs[1],pairs[0],unit,user,confirmation)
            finally:
                run("systemctl","unmask",unit)
                run("systemctl","daemon-reload")
            run("systemctl","start",unit)
            wait(ready)
            actual=(Path("/proc")/str(pid())/"cmdline").read_bytes().split(b"\x00")
            assert str(dirs[0]).encode() in actual and str(dirs[1]).encode() not in actual
            # Force real systemd startup failure only for the target pair.
            fail_hook=scripts/"reject-target.py"
            fail_hook.write_text("import os, sys\n"
                + "sys.exit(int(os.readlink("+repr(str(store/"center-pair-current"))+")=="+repr(pairs[1])+"))\n")
            fail_hook.chmod(0o644)
            with unit_path.open("a") as out:
                # Append in an explicit Service section (template ends in Install).
                out.write(f"\n[Service]\nExecStartPre=/usr/bin/python3 {fail_hook}\n")
            run("systemctl","daemon-reload")
            def pair_healthy(name):
                directory=dirs[pairs.index(name)]
                def matches():
                    try:
                        actual=(Path("/proc")/str(pid())/"cmdline").read_bytes().split(bytes([0]))
                        return str(directory).encode() in actual and ready()
                    except OSError:
                        return False
                try:
                    wait(matches)
                    return True
                except AssertionError:
                    return False
            assert upgrade_center(store,pairs[0],pairs[1],unit,user,confirmation,pair_healthy) is False
            assert os.readlink(store/"center-pair-current")==pairs[0]
            assert pair_healthy(pairs[0])
            # Kill a real maintenance process after creating the pending link,
            # before the atomic pointer replacement. Kernel releases its locks.
            import signal
            from unittest.mock import patch
            from center_maintenance_journal import read as read_journal
            child=os.fork()
            if child==0:
                replace=os.replace
                def interrupted_replace(src,dst,*args,**kwargs):
                    if Path(dst)==store/"center-pair-current":
                        os.kill(os.getpid(),signal.SIGKILL)
                    return replace(src,dst,*args,**kwargs)
                try:
                    with patch("center_pair.os.replace",side_effect=interrupted_replace):
                        upgrade_center(store,pairs[0],pairs[1],unit,user,confirmation,pair_healthy)
                finally:
                    os._exit(1)
            deadline=time.monotonic()+90
            while True:
                finished,status=os.waitpid(child,os.WNOHANG)
                if finished:
                    break
                if time.monotonic()>=deadline:
                    os.kill(child,signal.SIGKILL)
                    os.waitpid(child,0)
                    raise AssertionError("maintenance interruption timeout")
                time.sleep(.1)
            assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL
            assert read_journal(store)["phase"]=="switching"
            assert os.readlink(store/"center-pair-current")==pairs[0]
            assert os.readlink(store/"center-pair-pending")==pairs[1]
            assert recover_center(store,unit,user,confirmation,pair_healthy) is False
            assert read_journal(store)["phase"]=="rolled_back"
            assert not os.path.lexists(store/"center-pair-pending")
            assert os.readlink(store/"center-pair-current")==pairs[0]
            assert pair_healthy(pairs[0])
            try:
                recover_center(store,unit,user,confirmation,pair_healthy)
            except ValueError as exc:
                assert "no matching incomplete" in str(exc)
            else:
                raise AssertionError("terminal transaction recovered again")
            run("systemctl","stop",unit)
            # Historical server fixture only: package the independently built
            # historical executable with current ancillary test assets. This is
            # NOT a historical distribution or a deliverable package.
            from center_pair import HISTORICAL_CENTER
            from stage_candidate import stage
            sys.path.insert(0,str(ROOT/"tests"))
            from release_candidate import build
            historical=Path(sys.argv[4]).resolve()
            provenance=json.loads((evidence.parent/"historical-build.json").read_text())
            assert provenance["historical_commit"]==HISTORICAL_CENTER
            assert provenance["current_commit"]==sha
            assert hashlib.sha256(historical.read_bytes()).hexdigest()==provenance["historical_binary_sha256"]
            current_binary=store/("center-"+sha)/"bin/localtunnel-server"
            assert hashlib.sha256(current_binary.read_bytes()).hexdigest()==provenance["current_binary_sha256"]
            version=store/("center-"+sha)
            files={p.relative_to(version).as_posix():(p.read_bytes(),p.stat().st_mode&0o777)
                   for p in version.rglob("*") if p.is_file() and p.name!="manifest.json"}
            files["bin/localtunnel-server"]=(historical.read_bytes(),0o755)
            data,_=build("center",HISTORICAL_CENTER,files)
            fixture=root/"historical-fixture.tar.gz"
            fixture.write_bytes(data)
            stage(fixture,store,"center",HISTORICAL_CENTER,hashlib.sha256(data).hexdigest()).chmod(0o755)
            old_binary=store/("center-"+HISTORICAL_CENTER)/"bin/localtunnel-server"
            # Prepare genuine old state and its migrated copy as the service user.
            workspace=root/"migration"
            workspace.mkdir(mode=0o700)
            os.chown(workspace,uid,int(run("id","-g",user)))
            old_gen,new_gen="3"*32,"4"*32
            old_state,new_state=workspace/("state-"+old_gen),workspace/("state-"+new_gen)
            old_state.mkdir(mode=0o700)
            os.chown(old_state,uid,int(run("id","-g",user)))
            def as_user(binary,*args):
                return run("runuser","-u",user,"--",str(binary),*map(str,args))
            as_user(old_binary,"--add-node",old_state,"cross-build fixture")
            backup=workspace/"backup"
            as_user(old_binary,"--backup-db",old_state,backup)
            trusted=hashlib.sha256((backup/"snapshot.sqlite3").read_bytes()).hexdigest()
            as_user(current_binary,"--upgrade-db-snapshot",backup,new_state,trusted)
            as_user(current_binary,"--activate-restored-db",new_state,confirmation)
            # Move both states below root-owned ancestry for the launcher.
            old_dest,new_dest=root/old_state.name,root/new_state.name
            old_state.rename(old_dest)
            new_state.rename(new_dest)
            old_pair=register(store,HISTORICAL_CENTER,old_gen,old_dest)
            new_pair=register(store,sha,new_gen,new_dest)
            run("systemctl","mask",unit)
            run("systemctl","daemon-reload")
            select_offline(store,pairs[0],old_pair,unit,user,confirmation)
            # Remove previous deliberate failure hook; retain all sandboxing.
            unit_path.write_text("\n".join(line for line in lines if not line.startswith("ReadWritePaths="))
                                 +"\n[Service]\nReadWritePaths="+str(old_dest)+" "+str(new_dest)+"\n")
            run("systemctl","unmask",unit)
            run("systemctl","daemon-reload")
            run("systemctl","start",unit)
            def cross_healthy(name):
                executable,directory=(old_binary,old_dest) if name==old_pair else (current_binary,new_dest)
                def matches():
                    try:
                        proc=Path("/proc")/str(pid())
                        return (proc.stat().st_uid==uid and (proc/"exe").resolve(strict=True)==executable
                                and str(directory).encode() in (proc/"cmdline").read_bytes().split(bytes([0]))
                                and ready())
                    except OSError:
                        return False
                try:
                    wait(matches)
                    return True
                except AssertionError:
                    return False
            assert cross_healthy(old_pair)
            assert upgrade_center(store,old_pair,new_pair,unit,user,confirmation,cross_healthy) is True
            assert cross_healthy(new_pair)
            assert read_journal(store)["phase"]=="committed"
            run("systemctl","stop",unit)
            # Return to the old pair while ingress remains fenced, then
            # inject a real systemd failure before the new executable starts.
            run("systemctl","mask",unit)
            run("systemctl","daemon-reload")
            select_offline(store,new_pair,old_pair,unit,user,confirmation)
            fail_hook.write_text("import os, sys\n"
                + "sys.exit(int(os.readlink("+repr(str(store/"center-pair-current"))+")=="+repr(new_pair)+"))\n")
            with unit_path.open("a") as out:
                out.write(f"\n[Service]\nExecStartPre=/usr/bin/python3 {fail_hook}\n")
            run("systemctl","unmask",unit)
            run("systemctl","daemon-reload")
            run("systemctl","start",unit)
            assert cross_healthy(old_pair)
            previous_pid=pid()
            assert upgrade_center(store,old_pair,new_pair,unit,user,confirmation,cross_healthy) is False
            assert os.readlink(store/"center-pair-current")==old_pair
            assert read_journal(store)["phase"]=="rolled_back"
            assert not os.path.lexists(store/"center-pair-pending")
            assert cross_healthy(old_pair) and pid()!=previous_pid
            run("systemctl","stop",unit)
            # Both databases remain independently admissible; the rollback
            # must never downgrade the migrated database in place.
            from center_pair import check_pair_database, read_pair
            check_pair_database(store,read_pair(store,old_pair),user)
            check_pair_database(store,read_pair(store,new_pair),user)
            from historical_center_upgrade import inspect
            old_ledger,old_nodes=inspect(old_dest/"control.sqlite3")
            new_ledger,new_nodes=inspect(new_dest/"control.sqlite3")
            assert new_ledger[:len(old_ledger)]==old_ledger
            assert len(old_nodes)==len(new_nodes)==1
            assert old_nodes[0][:2]==new_nodes[0][:2]
            assert old_nodes[0][2]==1 and new_nodes[0][2]==0
            evidence.parent.mkdir(parents=True, exist_ok=True)
            evidence.write_text(json.dumps(dict(real_systemd_center=True, nonroot_runtime=True,
                private_state=True, immutable_to_service=True, crash_restart=True, manual_restart=True,
                stop=True, independent_relay_tree=True, real_cross_build_switch=True, real_cross_build_rollback=True), indent=2))
        finally:
            subprocess.run(["systemctl", "stop", unit], timeout=30, check=False)
            unit_path.unlink(missing_ok=True)
            run("systemctl", "daemon-reload")
            if created_user:
                import shutil
                shutil.rmtree(state_path, ignore_errors=True)
                run("userdel", user)

if __name__ == "__main__":
    main()
