"""Durable maintenance intent; incomplete records block a new upgrade.

Root-operated development store only. Recovery is deliberately manual until
the next increment verifies service and version state after interruption.
"""
import json
import os
from pathlib import Path
import re
import stat
import tempfile

PHASES=("prepared","stopping","switching","starting","rolling_back","restoring","committed","rolled_back")
TERMINAL=("committed","rolled_back")
NAME=".center-maintenance.json"

def validate(record):
    if (type(record) is not dict or set(record)!={"schema","old","new","unit","user","phase"}
        or type(record["schema"]) is not int or record["schema"]!=1
        or not all(isinstance(record[k],str) and re.fullmatch(r"center-pair-[0-9a-f]{40}-[0-9a-f]{32}",record[k]) for k in ("old","new"))
        or record["old"]==record["new"] or not isinstance(record["unit"],str)
        or not re.fullmatch(r"localtunnel-center(?:-[a-z0-9]+)?\.service",record["unit"])
        or not isinstance(record["user"],str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}",record["user"])
        or record["phase"] not in PHASES):
        raise ValueError("invalid maintenance journal")
    return record

def read(root):
    path=Path(root)/NAME
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>4096:
            raise ValueError("unsafe maintenance journal")
        return validate(json.loads(f.read(4097)))

def sync_dir(root):
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def write(root,record):
    validate(record)
    fd,name=tempfile.mkstemp(prefix=".center-journal-",dir=root)
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),0o600)
            json.dump(record,f,sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,Path(root)/NAME)
        sync_dir(root)
    finally:
        if os.path.lexists(name): os.unlink(name)

def begin(root,old,new,unit,user):
    previous=read(root)
    if previous and previous["phase"] not in TERMINAL:
        raise ValueError("incomplete maintenance requires operator recovery")
    record=dict(schema=1,old=old,new=new,unit=unit,user=user,phase="prepared")
    write(root,record)
    return record

def advance(root,record,phase):
    allowed={"prepared":("stopping","rolling_back"), "stopping":("switching","rolling_back"),
             "switching":("starting","rolling_back"),
             "starting":("committed","rolling_back"), "rolling_back":("restoring","rolling_back"),
             "restoring":("rolled_back","rolling_back")}
    if read(root)!=record or phase not in allowed.get(record["phase"],()):
        raise ValueError("invalid maintenance phase transition")
    updated=dict(record,phase=phase)
    write(root,updated)
    record.update(updated)
