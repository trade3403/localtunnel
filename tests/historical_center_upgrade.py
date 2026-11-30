"""Cross-build snapshot migration using real historical and current executables."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"deploy"))
from center_pair import database_preflight, HISTORICAL_CENTER

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def invoke(binary,*args,ok=True):
    result=subprocess.run([str(binary),*map(str,args)],capture_output=True,timeout=90)
    if (result.returncode==0)!=ok:
        raise AssertionError(f"unexpected exit status for {args[0]}: {result.returncode}")
    return result.stdout.decode().strip()

def inspect(path):
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
        ledger=db.execute("SELECT version,success,hex(checksum) FROM _sqlx_migrations ORDER BY version").fetchall()
        nodes=db.execute("SELECT id,name,enabled FROM nodes ORDER BY id").fetchall()
        return ledger,nodes

def main():
    old,new,evidence=map(lambda p:Path(p).resolve(),sys.argv[1:])
    build=json.loads(evidence.with_name("historical-build.json").read_text())
    assert digest(old)==build["historical_binary_sha256"]
    assert digest(new)==build["current_binary_sha256"]
    assert digest(old)!=digest(new)
    with tempfile.TemporaryDirectory(prefix="lt-cross-version-") as temp:
        root=Path(temp)
        live=root/"old"
        live.mkdir(mode=0o700)
        node=invoke(old,"--add-node",live,"historical fixture")
        backup=root/"backup"
        invoke(old,"--backup-db",live,backup)
        snap=backup/"snapshot.sqlite3"
        trusted=digest(snap)
        old_hash=digest(live/"control.sqlite3")
        assert build["historical_commit"]==HISTORICAL_CENTER
        database_preflight(old,live,HISTORICAL_CENTER)
        assert digest(live/"control.sqlite3")==old_hash
        before,nodes=inspect(snap)
        assert before and all(row[1]==1 for row in before)
        assert nodes==[(node,"historical fixture",1)]
        upgraded=root/"upgraded"
        invoke(new,"--upgrade-db-snapshot",backup,upgraded,"0"*64,ok=False)
        assert not upgraded.exists()
        invoke(new,"--upgrade-db-snapshot",backup,upgraded,trusted)
        assert (upgraded/"recovery-pending").is_file()
        invoke(new,"--add-node",upgraded,"blocked",ok=False)
        invoke(new,"--check-db-version",upgraded)
        after,new_nodes=inspect(upgraded/"control.sqlite3")
        assert after[:len(before)]==before
        assert all(row[1]==1 for row in after)
        assert new_nodes==[(node,"historical fixture",0)]
        invoke(new,"--activate-restored-db",upgraded,
               "old_center_and_all_data_planes_stopped_leases_expired_ports_clean")
        assert not (upgraded/"recovery-pending").exists()
        invoke(new,"--check-db-version",upgraded)
        assert digest(snap)==trusted
        assert digest(live/"control.sqlite3")==old_hash
        database_preflight(new,upgraded,build["current_commit"])
        # Never fall back to historical backup for an unknown commit.
        try:
            database_preflight(old,live,"0"*40)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("unknown historical version admitted")
        sidecar=live/"control.sqlite3-wal"
        sidecar.touch(mode=0o600)
        try:
            try:
                database_preflight(old,live,HISTORICAL_CENTER)
            except ValueError:
                pass
            else:
                raise AssertionError("historical sidecar admitted")
        finally:
            sidecar.unlink()
        assert digest(live/"control.sqlite3")==old_hash
        assert not list(root.glob(".snapshot-*"))
        evidence.write_text(json.dumps(dict(
            historical_commit=build["historical_commit"],current_commit=build["current_commit"],
            old_schema_versions=[row[0] for row in before],
            new_schema_versions=[row[0] for row in after],
            new_migrations=len(after)-len(before),
            distinct_binaries=True,real_historical_snapshot=True,
            source_unchanged=True,invalid_digest_rejected=True,
            inventory_preserved=True,nodes_disabled=True,activation_required=True,
            historical_preflight=True,unknown_version_rejected=True,sidecar_rejected=True),indent=2))

if __name__=="__main__":
    main()
