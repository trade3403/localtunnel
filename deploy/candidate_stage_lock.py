"""Shared Linux staging lock; kernel releases it when its owner exits."""
import os
import stat
import fcntl
from pathlib import Path
from contextlib import contextmanager

@contextmanager
def stage_lock(root):
    root=Path(root)
    fd=os.open(root/".stage-flock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
            raise ValueError("unsafe staging lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if os.path.lexists(root/".stage-lock"):
            raise ValueError("legacy staging lock requires operator inspection")
        yield
    finally:
        os.close(fd)
