import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"deploy"))
from center_pair import register,select_pair,read_pair,select_offline

def choose(root,old,new):
    return select_pair(root,old,new,admission=lambda old,new:None)

class PairTests(unittest.TestCase):
    def test_atomic_pair_and_compare_swap(self):
        with tempfile.TemporaryDirectory() as tmp, patch("center_pair.verify"):
            root=Path(tmp)
            a,b="a"*40,"b"*40
            x,y="1"*32,"2"*32
            s1,s2=root/("state-"+x),root/("state-"+y)
            for p in (s1,s2): p.mkdir(mode=0o700)
            p1,p2=register(root,a,x,s1),register(root,b,y,s2)
            self.assertEqual(choose(root,None,p1)["state"],str(s1))
            with self.assertRaises(ValueError): choose(root,None,p2)
            self.assertEqual(choose(root,p1,p2)["commit"],b)
            self.assertEqual(read_pair(root,os.readlink(root/"center-pair-current"))["state"],str(s2))
            with self.assertRaises(ValueError): choose(root,p1,p2)
            self.assertEqual(choose(root,p2,p1)["state"],str(s1))
            with self.assertRaises(FileExistsError): register(root,a,x,s1)
            (root/"center-pair-pending").symlink_to(p2)
            with self.assertRaises(ValueError): choose(root,p1,p2)
            self.assertEqual(os.readlink(root/"center-pair-current"),p1)
    def test_checked_selection_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch("center_pair.verify"):
            root=Path(tmp)
            a,b="a"*40,"b"*40
            x,y="1"*32,"2"*32
            s1,s2=root/("state-"+x),root/("state-"+y)
            for p in (s1,s2): p.mkdir(mode=0o700)
            p1,p2=register(root,a,x,s1),register(root,b,y,s2)
            choose(root,None,p1)
            args=(root,p1,p2,"localtunnel-center.service","service-user","old_center_and_all_data_planes_stopped_leases_expired_ports_clean")
            with patch("center_pair.offline_center",side_effect=ValueError("active")):
                with self.assertRaises(ValueError): select_offline(*args)
            with patch("center_pair.offline_center"), patch("center_pair.check_pair_database",side_effect=ValueError("schema mismatch")):
                with self.assertRaises(ValueError): select_offline(*args)
            self.assertEqual(os.readlink(root/"center-pair-current"),p1)
            self.assertFalse(os.path.lexists(root/"center-pair-pending"))
            with patch("center_pair.offline_center") as offline, patch("center_pair.check_pair_database") as check:
                select_offline(*args)
                self.assertEqual(offline.call_count,2)
                self.assertEqual(check.call_count,2)
            self.assertEqual(os.readlink(root/"center-pair-current"),p2)
    def test_maintenance_journal(self):
        from center_maintenance_journal import begin, advance, read, NAME
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            old="center-pair-"+"a"*40+"-"+"1"*32
            new="center-pair-"+"b"*40+"-"+"2"*32
            args=(root,old,new,"localtunnel-center.service","service-user")
            record=begin(*args)
            self.assertEqual(read(root),record)
            self.assertEqual((root/NAME).stat().st_mode & 0o777,0o600)
            with self.assertRaises(ValueError): begin(*args)
            with self.assertRaises(ValueError): advance(root,record,"committed")
            for phase in ("stopping","switching","starting","rolling_back","restoring","rolled_back"):
                advance(root,record,phase)
                self.assertEqual(read(root),record)
            record=begin(*args)
            for phase in ("stopping","switching","starting","committed"):
                advance(root,record,phase)
            (root/NAME).write_text("{}")
            with self.assertRaises(ValueError): begin(*args)
            (root/NAME).unlink()
            (root/NAME).symlink_to(root/"missing")
            with self.assertRaises(OSError): begin(*args)
if __name__=="__main__": unittest.main()
