import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"deploy"))
from signed_manifest import canonical, verify, DOMAIN

class ManifestTests(unittest.TestCase):
    def test_real_ed25519(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def cmd(*args):
                subprocess.run(["/usr/bin/openssl",*args],check=True,capture_output=True,timeout=10)
            key=root/"private.pem"
            pub=root/"public.der"
            cmd("genpkey","-algorithm","ED25519","-out",str(key))
            cmd("pkey","-in",str(key),"-pubout","-outform","DER","-out",str(pub))
            public=pub.read_bytes()
            pin=hashlib.sha256(public).hexdigest()
            sha="a"*40
            value=dict(schema=1,product="LocalTunnel",channel="development",commit=sha,files=[
                dict(path=name,size=10,sha256="b"*64) for name in (
                    "localtunnel-center-linux-x86_64-"+sha[:12]+"-unsigned.tar.gz",
                    "localtunnel-relay-linux-x86_64-"+sha[:12]+"-unsigned.tar.gz",
                    "localtunnel-desktop-windows-x86_64.exe")])
            raw=canonical(value)
            msg=root/"message"
            sig=root/"sig"
            msg.write_bytes(DOMAIN+raw)
            cmd("pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(msg),"-out",str(sig))
            signature=sig.read_bytes()
            self.assertEqual(verify(raw,signature,public,pin),json.loads(raw))
            for args in [
                (raw,signature,public,"0"*64),
                (raw,bytes([signature[0]^1])+signature[1:],public,pin),
                (raw+b" ",signature,public,pin),
                (raw.replace(b"bbbb",b"cccc",1),signature,public,pin),
                (raw,signature,b"x"*44,hashlib.sha256(b"x"*44).hexdigest()),
                (raw,signature[:-1],public,pin)]:
                with self.assertRaises(ValueError): verify(*args)
            cmd("genpkey","-algorithm","ED25519","-out",str(key))
            cmd("pkey","-in",str(key),"-pubout","-outform","DER","-out",str(pub))
            other=pub.read_bytes()
            with self.assertRaises(ValueError): verify(raw,signature,other,pin)
            with self.assertRaises(ValueError): verify(raw,signature,other,hashlib.sha256(other).hexdigest())
            for bad in (dict(value,channel="production"),dict(value,schema=True),
                        dict(value,files=value["files"][:2]),dict(value,files=[value["files"][0]]*3)):
                with self.assertRaises(ValueError): canonical(bad)

if __name__=="__main__": unittest.main()
