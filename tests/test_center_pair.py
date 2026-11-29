import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"deploy"))
from center_pair import register,select_pair,read_pair

class PairTests(unittest.TestCase):
    def test_atomic_pair_and_compare_swap(self):
        with tempfile.TemporaryDirectory() as tmp, patch("center_pair.verify"):
            root=Path(tmp)
            a,b="a"*40,"b"*40
            x,y="1"*32,"2"*32
            s1,s2=root/("state-"+x),root/("state-"+y)
            for p in (s1,s2): p.mkdir(mode=0o700)
            p1,p2=register(root,a,x,s1),register(root,b,y,s2)
            self.assertEqual(select_pair(root,None,p1)["state"],str(s1))
            with self.assertRaises(ValueError): select_pair(root,None,p2)
            self.assertEqual(select_pair(root,p1,p2)["commit"],b)
            self.assertEqual(read_pair(root,os.readlink(root/"center-pair-current"))["state"],str(s2))
            with self.assertRaises(ValueError): select_pair(root,p1,p2)
            self.assertEqual(select_pair(root,p2,p1)["state"],str(s1))
            with self.assertRaises(FileExistsError): register(root,a,x,s1)
            (root/"center-pair-pending").symlink_to(p2)
            with self.assertRaises(ValueError): select_pair(root,p1,p2)
            self.assertEqual(os.readlink(root/"center-pair-current"),p1)
if __name__=="__main__": unittest.main()
