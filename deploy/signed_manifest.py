"""Development-only signed manifest verification; never authorizes production."""
import json
import re
import subprocess
import tempfile
from pathlib import Path
import hashlib

DOMAIN=b"LocalTunnel development manifest v1\x00"

def canonical(value):
    if type(value) is not dict or set(value)!={"schema","product","channel","commit","files"}:
        raise ValueError("invalid manifest fields")
    if type(value["schema"]) is not int or value["schema"]!=1 or value["product"]!="LocalTunnel" or value["channel"]!="development":
        raise ValueError("invalid manifest identity")
    sha=value["commit"]
    if not isinstance(sha,str) or not re.fullmatch("[0-9a-f]{40}",sha):
        raise ValueError("invalid commit")
    expected={
        "localtunnel-center-linux-x86_64-"+sha[:12]+"-unsigned.tar.gz",
        "localtunnel-relay-linux-x86_64-"+sha[:12]+"-unsigned.tar.gz",
        "localtunnel-desktop-windows-x86_64.exe"}
    files=value["files"]
    if type(files) is not list or len(files)!=3:
        raise ValueError("invalid file list")
    seen=set()
    for f in files:
        if type(f) is not dict or set(f)!={"path","size","sha256"}:
            raise ValueError("invalid file metadata")
        if type(f["path"]) is not str or f["path"] not in expected or f["path"] in seen:
            raise ValueError("invalid path")
        seen.add(f["path"])
        if type(f["size"]) is not int or not 0<f["size"]<=512*1024*1024:
            raise ValueError("invalid size")
        if type(f["sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}",f["sha256"]):
            raise ValueError("invalid digest")
    normalized=dict(value,files=sorted(files,key=lambda f:f["path"]))
    return json.dumps(normalized,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def verify(raw,signature,public_key_der,expected_key_sha256):
    """Trust anchor is supplied independently, never extracted from manifest."""
    if len(raw)>16384 or len(signature)!=64 or len(public_key_der)!=44:
        raise ValueError("invalid signature input length")
    # RFC 8410 canonical Ed25519 SubjectPublicKeyInfo.
    if not public_key_der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("not an Ed25519 key")
    if hashlib.sha256(public_key_der).hexdigest()!=expected_key_sha256:
        raise ValueError("untrusted public key")
    value=json.loads(raw)
    if canonical(value)!=raw:
        raise ValueError("noncanonical manifest")
    with tempfile.TemporaryDirectory(prefix="lt-signature-") as tmp:
        root=Path(tmp)
        for name,data in (("key.der",public_key_der),("signature",signature),("message",DOMAIN+raw)):
            (root/name).write_bytes(data)
        result=subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-keyform","DER",
            "-inkey",str(root/"key.der"),"-rawin","-in",str(root/"message"),
            "-sigfile",str(root/"signature")],capture_output=True,timeout=10)
        if result.returncode!=0:
            raise ValueError("signature verification failed")
    return value
