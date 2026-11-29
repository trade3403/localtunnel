//! Trusted local Linux snapshot and new-directory recovery. No HTTP surface.
use sha2::{Digest,Sha256};
use std::io::{Read,Write};
use sqlx::{Connection,SqliteConnection,sqlite::SqliteConnectOptions};
use std::{ffi::CString,fs,io,path::{Path,PathBuf},os::unix::{ffi::OsStrExt,fs::{DirBuilderExt,MetadataExt,PermissionsExt,OpenOptionsExt}},time::Duration};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const MAX_BYTES:u64=256*1024*1024;
const SNAPSHOT:&str="snapshot.sqlite3";
const CONTROL:&str="control.sqlite3";
const PENDING:&str="recovery-pending";

pub fn require_activated(root:&Path)->Result<()>{
    absent(&root.join(PENDING)).map_err(|_|"recovered database requires explicit activation".into())
}

pub fn activate(root:&Path,confirmation:&str)->Result<()>{
    if confirmation!="old_center_and_all_data_planes_stopped_leases_expired_ports_clean"{
        return Err("explicit offline recovery confirmation required".into())
    }
    let root=private_dir(root)?;
    standalone(&root.join(CONTROL))?;
    let marker=root.join(PENDING);
    if regular(&marker)?!=0 || fs::symlink_metadata(&marker)?.permissions().mode()&0o777!=0o600{
        return Err("invalid recovery marker".into())
    }
    fs::remove_file(&marker)?;
    fs::File::open(&root)?.sync_all()?;
    Ok(())
}

pub async fn check_current(root:&Path)->Result<()>{
    let root=private_dir(root)?;
    let path=root.join(CONTROL);
    standalone(&path)?;
    let mut db=connect(&path,true).await?;
    validate(&mut db).await?;
    db.close().await?;
    standalone(&path)?;
    Ok(())
}

fn private_dir(path:&Path)->Result<PathBuf>{
    let m=fs::symlink_metadata(path)?;
    if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.permissions().mode()&0o077!=0{
        return Err("expected owned private directory".into())
    }
    Ok(path.canonicalize()?)
}
fn absent(path:&Path)->Result<()>{
    match fs::symlink_metadata(path){
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),
        Err(e)=>Err(e.into()),
        Ok(_)=>Err("destination or sidecar already exists".into()),
    }
}
fn regular(path:&Path)->Result<u64>{
    let m=fs::symlink_metadata(path)?;
    if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||
        m.permissions().mode()&0o077!=0||m.len()>MAX_BYTES{
        return Err("unsafe or oversized database file".into())
    }
    Ok(m.len())
}
fn standalone(path:&Path)->Result<()>{
    if regular(path)?==0{return Err("empty snapshot".into())}
    for suffix in ["-wal","-shm","-journal"]{
        let mut side=path.as_os_str().to_os_string();side.push(suffix);
        absent(Path::new(&side))?;
    }
    Ok(())
}
async fn connect(path:&Path,read_only:bool)->Result<SqliteConnection>{
    Ok(SqliteConnection::connect_with(&SqliteConnectOptions::new()
        .filename(path).create_if_missing(false).read_only(read_only)
        .foreign_keys(true).busy_timeout(Duration::from_secs(3))).await?)
}
async fn validate_version(conn:&mut SqliteConnection,allow_older:bool)->Result<()>{
    let integrity=sqlx::query_scalar::<_,String>("PRAGMA integrity_check(1)").fetch_all(&mut *conn).await?;
    if integrity.as_slice()!=["ok"]{return Err("database integrity check failed".into())}
    if sqlx::query("SELECT 1 FROM pragma_foreign_key_check LIMIT 1").fetch_optional(&mut *conn).await?.is_some(){
        return Err("database foreign keys invalid".into())
    }
    let rows=sqlx::query_as::<_,(i64,bool,Vec<u8>)>("SELECT version,success,checksum FROM _sqlx_migrations ORDER BY version").fetch_all(&mut *conn).await?;
    let count=crate::MIGRATOR.iter().count();
    if rows.is_empty() || rows.len()>count || (!allow_older && rows.len()!=count){
        return Err("unsupported migration inventory".into())
    }
    for ((version,success,checksum),expected) in rows.iter().zip(crate::MIGRATOR.iter()){
        if !*success||*version!=expected.version||checksum.as_slice()!=expected.checksum.as_ref(){
            return Err("unsupported migration checksum".into())
        }
    }
    // Also compare actual table/index/trigger definitions with a migrated
    // empty database. Migration bookkeeping alone does not prove the schema.
    let mut reference=SqliteConnection::connect("sqlite::memory:").await?;
    // SQLx creates the canonical bookkeeping table. Apply exactly the
    // authenticated prefix, not the untrusted database's SQL definitions.
    let prefix=sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(crate::MIGRATOR.iter().take(rows.len()).cloned().collect()),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    prefix.run(&mut reference).await?;
    let sql="SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name";
    let actual=sqlx::query_as::<_,(String,String,String,Option<String>)>(sql).fetch_all(&mut *conn).await?;
    let expected=sqlx::query_as::<_,(String,String,String,Option<String>)>(sql).fetch_all(&mut reference).await?;
    reference.close().await?;
    if actual!=expected{return Err("unexpected database schema".into())}
    Ok(())
}
async fn validate(conn:&mut SqliteConnection)->Result<()>{validate_version(conn,false).await}
struct Staging(PathBuf);
impl Drop for Staging{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn publish(stage:&Path,dest:&Path)->Result<()>{
    let from=CString::new(stage.as_os_str().as_bytes())?;
    let to=CString::new(dest.as_os_str().as_bytes())?;
    // Atomic directory publication without replacing even an empty directory.
    if unsafe{libc::renameat2(libc::AT_FDCWD,from.as_ptr(),libc::AT_FDCWD,to.as_ptr(),libc::RENAME_NOREPLACE)}!=0{
        return Err(io::Error::last_os_error().into())
    }
    Ok(())
}
pub async fn run(source:&Path,dest:&Path,restore:bool,expected_digest:Option<&str>,upgrade:bool)->Result<Option<String>>{
    run_with_migrator(source,dest,restore,expected_digest,upgrade,&crate::MIGRATOR).await
}
async fn run_with_migrator(source:&Path,dest:&Path,restore:bool,expected_digest:Option<&str>,upgrade:bool,migrator:&sqlx::migrate::Migrator)->Result<Option<String>>{
    if upgrade && !restore{return Err("upgrade requires verified restore".into())}
    if restore && expected_digest.is_none(){return Err("trusted snapshot SHA-256 required".into())}
    if let Some(value)=expected_digest {
        if !restore || value.len()!=64 || !value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("invalid expected SHA-256".into())
        }
    }
    let source=private_dir(source)?;
    let name=dest.file_name().and_then(|v|v.to_str()).ok_or("invalid destination name")?;
    if name.is_empty()||name.len()>64||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){
        return Err("invalid destination name".into())
    }
    let parent=private_dir(dest.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?;
    let dest=parent.join(name);
    absent(&dest)?;
    if parent.starts_with(&source){return Err("destination must be outside source directory".into())}
    let input=if restore{
        let path=source.join(SNAPSHOT);
        standalone(&path)?;
        path
    }else{
        // Existing data_path enforces private owner and link checks; no
        // create-if-missing or migration of the source in this command.
        let path=crate::data_path(&source)?;
        let mut size=regular(&path)?;
        if size==0{return Err("empty source database".into())}
        for suffix in ["-wal","-journal","-shm"]{
            let side=source.join(format!("{CONTROL}{suffix}"));
            match fs::symlink_metadata(&side){
                Ok(_)=>size=size.checked_add(regular(&side)?).ok_or("source size overflow")?,
                Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        if size>MAX_BYTES{return Err("source budget exceeded".into())}
        path
    };
    let stage=parent.join(format!(".snapshot-{}",hex::encode(crate::auth::random::<16>().map_err(|_|"random generation failed")?)));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let stage=Staging(stage);
    let output=stage.0.join(if restore{CONTROL}else{SNAPSHOT});
    // Verify the exact private copy subsequently consumed by SQLite.
    let verified_input=stage.0.join("verified-input.sqlite3");
    let input=if let Some(expected)=expected_digest {
        let mut reader=fs::File::open(&input)?.take(MAX_BYTES+1);
        let mut writer=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&verified_input)?;
        let mut hash=Sha256::new();
        let mut buf=[0u8;65536];
        let mut total=0u64;
        loop {
            let n=reader.read(&mut buf)?;
            if n==0{break}
            total+=n as u64;
            if total>MAX_BYTES{return Err("source budget exceeded".into())}
            hash.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
        }
        drop(writer);
        if hex::encode(hash.finalize())!=expected{return Err("snapshot SHA-256 mismatch".into())}
        verified_input.clone()
    }else{input};
    let mut src=connect(&input,true).await?;
    // SQLite performs a consistent snapshot, including committed WAL data;
    // never copy a live main file alone. Bound parameters, no SQL path interpolation.
    sqlx::query("VACUUM INTO ?").bind(output.to_str().ok_or("invalid snapshot path")?).execute(&mut src).await?;
    src.close().await?;
    if expected_digest.is_some(){
        standalone(&verified_input)?;
        fs::remove_file(&verified_input)?;
    }
    // VACUUM INTO creates a new file inside our exclusively owned 0700
    // staging directory. Explicit mode also covers callers without CLI umask.
    fs::set_permissions(&output,fs::Permissions::from_mode(0o600))?;
    standalone(&output)?;
    let mut copy=connect(&output,false).await?;
    if upgrade{
        validate_version(&mut copy,true).await?;
        #[cfg(test)]
        if std::env::var_os("LT_TEST_INTERRUPTED_UPGRADE_ROOT").is_some(){
            let prefix=sqlx::migrate::Migrator{
                migrations:std::borrow::Cow::Owned(crate::MIGRATOR.iter().take(20).cloned().collect()),
                ..sqlx::migrate::Migrator::DEFAULT
            };
            prefix.run(&mut copy).await?;
            fs::write(stage.0.join("test-migration-20-committed"),b"20")?;
        }
        migrator.run(&mut copy).await?;
    }
    validate(&mut copy).await?;
    if restore{
        // Prevent stale tokens, DNS authorization and runtime commands from
        // coming back after rollback. Keep owner/mapping/history records.
        let mut tx=copy.begin().await?;
        for statement in [
            // Restored node identities must not resurrect snapshot credentials.
            "INSERT INTO relay_identity_audit(node_id,generation,event) SELECT node_id,generation+1,'revoked' FROM relay_identities WHERE token_digest IS NOT NULL",
            "UPDATE relay_identities SET token_digest=NULL,generation=generation+1,changed_at=unixepoch() WHERE token_digest IS NOT NULL",
            "UPDATE relay_grants SET revoked_at=unixepoch() WHERE revoked_at IS NULL",
            "UPDATE relay_budget_grants SET revoked_at=max(issued_at,unixepoch()) WHERE revoked_at IS NULL",
            "DELETE FROM relay_heartbeat",
            // Require explicit local operator re-admission of every node.
            "UPDATE nodes SET enabled=0 WHERE enabled=1",
            "DELETE FROM admin_sessions",
            "DELETE FROM device_pairings",
            "DELETE FROM device_status",
            "DELETE FROM runtime_requests",
            "UPDATE mappings SET enabled=0,revision=revision+1 WHERE enabled=1",
            "UPDATE devices SET enabled=0,credential_digest=randomblob(32),revision=revision+1",
            "UPDATE domains SET verified_at=NULL,verification_token=NULL WHERE verified_at IS NOT NULL OR verification_token IS NOT NULL",
        ]{sqlx::query(statement).execute(&mut *tx).await?;}
        tx.commit().await?;
        validate(&mut copy).await?;
    }
    copy.close().await?;
    standalone(&output)?;
    let digest=if restore{None}else{
        let mut file=fs::File::open(&output)?;
        let mut hash=Sha256::new();
        io::copy(&mut file,&mut hash)?;
        Some(hex::encode(hash.finalize()))
    };
    fs::File::open(&output)?.sync_all()?;
    // Verified recovery is deliberately inert until the trusted operator
    // confirms external fencing. Every restore requires this gate.
    if restore{
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(stage.0.join(PENDING))?.sync_all()?;
    }
    fs::File::open(&stage.0)?.sync_all()?;
    publish(&stage.0,&dest)?;
    // If parent sync fails publication may already have occurred; never
    // remove a published destination on an uncertain durability outcome.
    fs::File::open(&parent)?.sync_all()?;
    Ok(digest)
}

#[cfg(test)]
mod migration_failure_tests {
    use super::*;
    use sqlx::migrate::{Migration,MigrationType,Migrator};
    use std::borrow::Cow;

    // Separate test process: stop only after a genuine pending migration has
    // committed, before any candidate publication. Never reachable in release CLI.
    #[tokio::test]
    async fn interrupted_upgrade_child() -> Result<()> {
        let Some(root)=std::env::var_os("LT_TEST_INTERRUPTED_UPGRADE_ROOT") else{return Ok(())};
        let root=PathBuf::from(root);
        let digest=hex::encode(Sha256::digest(fs::read(root.join("backup").join(SNAPSHOT))?));
        let mut migrations:Vec<_>=crate::MIGRATOR.iter().take(20).cloned().collect();
        // SQLite executes this long bounded recursive statement in the next
        // migration transaction. The parent observes migration 20 on disk.
        migrations.push(Migration::new(21,Cow::Borrowed("test interruption"),MigrationType::Simple,Cow::Borrowed("CREATE TABLE interrupted_work(id INTEGER PRIMARY KEY); UPDATE nodes SET name='interrupted'; WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<100000000) SELECT sum(n) FROM seq;"),false));
        let migrator=Migrator{migrations:Cow::Owned(migrations),..Migrator::DEFAULT};
        run_with_migrator(&root.join("backup"),&root.join("recovered"),true,Some(&digest),true,&migrator).await?;
        Err("interruption child unexpectedly completed".into())
    }

    #[tokio::test]
    async fn killed_upgrade_never_publishes_and_can_retry() -> Result<()> {
        let parent=std::env::temp_dir().join(format!("lt-kill-upgrade-{}",hex::encode(crate::auth::random::<16>().map_err(|_|"random generation failed")?)));
        fs::DirBuilder::new().mode(0o700).create(&parent)?;
        let _cleanup=Staging(parent.clone());
        let source=parent.join("backup");
        fs::DirBuilder::new().mode(0o700).create(&source)?;
        let snapshot=source.join(SNAPSHOT);
        let mut db=SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&snapshot).create_if_missing(true).foreign_keys(true)).await?;
        let prefix=Migrator{migrations:Cow::Owned(crate::MIGRATOR.iter().take(19).cloned().collect()),..Migrator::DEFAULT};
        prefix.run(&mut db).await?;
        sqlx::query("INSERT INTO nodes(id,name) VALUES ('legacy-node','original')").execute(&mut db).await?;
        db.close().await?;
        fs::set_permissions(&snapshot,fs::Permissions::from_mode(0o600))?;
        let original=fs::read(&snapshot)?;
        let digest=hex::encode(Sha256::digest(&original));
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
        let mut child=ChildGuard(std::process::Command::new(std::env::current_exe()?)
            .args(["--exact","backup::migration_failure_tests::interrupted_upgrade_child","--nocapture"])
            .env("LT_TEST_INTERRUPTED_UPGRADE_ROOT",&parent)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn()?);
        let deadline=std::time::Instant::now()+Duration::from_secs(20);
        let abandoned=loop{
            assert!(child.0.try_wait()?.is_none(),"migration child exited before interruption");
            let mut observed=None;
            for entry in fs::read_dir(&parent)?{
                let entry=entry?;
                if !entry.file_name().to_string_lossy().starts_with(".snapshot-"){continue}
                let file=entry.path().join(CONTROL);
                // A rollback journal created after migration 20 indicates
                // that the next migration has begun writing its transaction.
                if entry.path().join("test-migration-20-committed").is_file() && file.with_file_name("control.sqlite3-journal").metadata().is_ok_and(|m|m.len()>512){
                    observed=Some(entry.path());
                    break
                }
            }
            if let Some(path)=observed{break path}
            assert!(std::time::Instant::now()<deadline,"no active migration journal observed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        child.0.kill()?;
        let status=child.0.wait()?;
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(),Some(libc::SIGKILL));
        let dest=parent.join("recovered");
        assert!(!dest.exists());
        assert_eq!(fs::read(&snapshot)?,original);
        assert!(abandoned.is_dir());
        // Never resume or publish abandoned bytes. A fresh staging directory
        // is used on retry; cleanup of orphaned directories is separate.
        run(&source,&dest,true,Some(&digest),true).await?;
        assert!(dest.join(PENDING).is_file());
        assert!(abandoned.is_dir());
        let mut recovered=connect(&dest.join(CONTROL),true).await?;
        validate(&mut recovered).await?;
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT name FROM nodes WHERE id='legacy-node'").fetch_one(&mut recovered).await?,"original");
        recovered.close().await?;
        assert_eq!(fs::read(&snapshot)?,original);
        Ok(())
    }

    #[tokio::test]
    async fn failed_sql_migration_never_publishes_and_can_retry() -> Result<()> {
        let parent=std::env::temp_dir().join(format!("lt-upgrade-test-{}",hex::encode(crate::auth::random::<16>().map_err(|_|"random generation failed")?)));
        fs::DirBuilder::new().mode(0o700).create(&parent)?;
        let cleanup=Staging(parent.clone());
        let source=parent.join("backup");
        fs::DirBuilder::new().mode(0o700).create(&source)?;
        let snapshot=source.join(SNAPSHOT);
        let mut db=SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&snapshot).create_if_missing(true).foreign_keys(true)).await?;
        let prefix=Migrator {
            migrations:Cow::Owned(crate::MIGRATOR.iter().take(19).cloned().collect()),
            ..Migrator::DEFAULT
        };
        prefix.run(&mut db).await?;
        sqlx::query("INSERT INTO nodes(id,name) VALUES ('legacy-node','original')").execute(&mut db).await?;
        db.close().await?;
        fs::set_permissions(&snapshot,fs::Permissions::from_mode(0o600))?;
        let original=fs::read(&snapshot)?;
        let digest=hex::encode(Sha256::digest(&original));
        // At least one genuine pending migration runs before the injected
        // SQL fails. The preceding statement in the same migration succeeds
        // on a real SQLite connection, then a UNIQUE violation aborts it.
        let mut migrations:Vec<_>=crate::MIGRATOR.iter().take(20).cloned().collect();
        migrations.push(Migration::new(21,Cow::Borrowed("test failure"),MigrationType::Simple,Cow::Borrowed("CREATE TABLE injected_failure(id INTEGER PRIMARY KEY); INSERT INTO injected_failure VALUES (1); INSERT INTO injected_failure VALUES (1);"),false));
        let failing=Migrator {migrations:Cow::Owned(migrations),..Migrator::DEFAULT};
        let dest=parent.join("recovered");
        let error=run_with_migrator(&source,&dest,true,Some(&digest),true,&failing).await.unwrap_err();
        let message=error.to_string();
        assert!(message.contains("21") && message.contains("UNIQUE"),"unexpected migration failure: {message}");
        assert!(!dest.exists());
        assert_eq!(fs::read(&snapshot)?,original);
        assert_eq!(fs::read_dir(&parent)?.count(),1);
        // Retry identical input and destination using the genuine migrator.
        run(&source,&dest,true,Some(&digest),true).await?;
        assert!(dest.join(PENDING).is_file());
        let mut recovered=connect(&dest.join(CONTROL),true).await?;
        validate(&mut recovered).await?;
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT name FROM nodes WHERE id='legacy-node'").fetch_one(&mut recovered).await?,"original");
        assert_eq!(sqlx::query_scalar::<_,i64>("SELECT enabled FROM nodes WHERE id='legacy-node'").fetch_one(&mut recovered).await?,0);
        recovered.close().await?;
        assert_eq!(fs::read(&snapshot)?,original);
        drop(cleanup);
        Ok(())
    }
}
