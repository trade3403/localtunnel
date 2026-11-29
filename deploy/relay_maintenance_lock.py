"""Process-lifetime maintenance lock. Never unlink the lock inode."""
import os
import stat
import fcntl
from contextlib import contextmanager
from pathlib import Path

@contextmanager
def maintenance_lock(root):
    path=Path(root)/".maintenance-flock"
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
            raise ValueError("unsafe maintenance lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if os.path.lexists(Path(root)/".maintenance-lock"):
            raise ValueError("legacy maintenance lock requires operator inspection")
        yield
    finally:
        os.close(fd)
