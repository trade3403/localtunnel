"""Real TLS relay systemd service on a disposable CI VM; no production deployment."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

from systemd_center_e2e import ROOT, run, wait, publish

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def main():
    if os.geteuid() != 0 or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise RuntimeError("requires disposable systemd VM")
    packages, sha, evidence = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    users = ("ltv10ctr", "ltv10relay")
    states = [Path("/var/lib") / ("localtunnel-" + u) for u in users]
    units = ["localtunnel-" + u + ".service" for u in users]
    paths = [Path("/run/systemd/system") / u for u in units]
    if any(os.path.lexists(p) for p in states + paths) or any(
            subprocess.run(["id", u], capture_output=True).returncode == 0 for u in users):
        raise RuntimeError("fixture collision")
    created = []
    proxy = None
    with tempfile.TemporaryDirectory(prefix="lt-relay-", dir="/var/lib") as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        store = root / "versions"
        store.mkdir(mode=0o755)
        for role in ("center", "relay"):
            archive = packages / f"localtunnel-{role}-linux-x86_64-{sha[:12]}-unsigned.tar.gz"
            publish(archive, store, role, sha, hashlib.sha256(archive.read_bytes()).hexdigest())
        cb = store / "center-current/bin/localtunnel-server"
        rb = store / "relay-current/bin/localtunnel-relay"
        cp, tp = port(), port()
        while tp == cp:
            tp = port()
        try:
            for u, state in zip(users, states):
                run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", u)
                created.append(u)
                state.mkdir(mode=0o700)
                shutil.chown(state, user=u, group=u)
            def operator(action, *args, data=None):
                return run("runuser", "-u", users[0], "--", str(cb), action, str(states[0]), *map(str,args),
                           input=None if data is None else json.dumps(data), stderr=subprocess.PIPE)
            operator("--init-admin", data={"username":"owner","password":secrets.token_hex(24)})
            node = operator("--add-node", "systemd TLS relay")
            token = operator("--relay-issue", node)
            private = root / "tls"
            private.mkdir(mode=0o700)
            ca, cak, cert, key, csr = [private / x for x in ("ca.pem","ca.key","leaf.pem","leaf.key","leaf.csr")]
            def openssl(*args):
                subprocess.run(["openssl", *map(str,args)], check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=20)
            openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=LT test CA",
                    "-keyout",cak,"-out",ca,"-addext","basicConstraints=critical,CA:TRUE")
            openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",key,"-out",csr)
            ext = private / "extensions"
            ext.write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
            openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",cak,"-CAcreateserial","-days","2","-extfile",ext,"-out",cert)
            for name, content in (("relay.token",(token+"\n").encode()),("center-ca.pem",ca.read_bytes())):
                p = states[1] / name
                p.write_bytes(content)
                p.chmod(0o600)
                shutil.chown(p,user=users[1],group=users[1])
            for i, role in enumerate(("center","relay")):
                template = (ROOT / "deploy/systemd" / f"localtunnel-{role}.service.example").read_text()
                template = template.replace("User=localtunnel-"+role,"User="+users[i]).replace("Group=localtunnel-"+role,"Group="+users[i])
                template = template.replace("StateDirectory=localtunnel-"+role,"StateDirectory="+states[i].name)
                template = template.replace("/var/lib/localtunnel-"+role,str(states[i]))
                template = template.replace("/opt/localtunnel/"+role+"-current/bin/localtunnel-"+("server" if i==0 else "relay"),str(cb if i==0 else rb))
                template = template.replace(" 8080"," "+str(cp)) if i==0 else template.replace("center.example.invalid 443 REPLACE_NODE_ID 1 0",f"localhost {tp} {node} 1 5")
                paths[i].write_text(template)
            run("systemctl","daemon-reload")
            run("systemctl","start",units[0])
            conf = (ROOT / "deploy/relay-control-nginx.conf.example").read_text()
            for name,value in {"LISTEN":f"127.0.0.1:{tp}","HOST":"localhost","CERT":cert,"KEY":key,"CENTER_PORT":cp}.items():
                conf = conf.replace("@"+name+"@",str(value))
            config = private / "nginx.conf"
            config.write_text("pid "+str(private/"nginx.pid")+";\nerror_log stderr crit;\nevents {}\nhttp {\n"+
                              "\n".join(x+"_temp_path "+str(private/x)+";" for x in ("client_body","proxy","fastcgi","uwsgi","scgi"))+
                              "\n"+conf+"\n}\n")
            proxy = subprocess.Popen(["nginx","-p",str(private)+"/","-c",str(config),"-g","daemon off;"],
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
            def heartbeat():
                try:
                    req = urllib.request.Request(f"https://localhost:{tp}/api/v1/relay/heartbeat",headers={"Authorization":"Bearer "+token})
                    with opener.open(req,timeout=2) as res:
                        value=json.load(res)
                        return value if value["fresh"] and value["node_id"]==node and value["capacity"]==5 else None
                except OSError:
                    return None
            def pid(i):
                return int(run("systemctl","show","-p","MainPID","--value",units[i]))
            run("systemctl","start",units[1])
            wait(heartbeat)
            first = pid(1)
            assert first > 1 and (Path("/proc")/str(first)).stat().st_uid == int(run("id","-u",users[1]))
            assert subprocess.run(["runuser","-u",users[1],"--","test","-r",str(states[0]/"control.sqlite3")]).returncode != 0
            assert subprocess.run(["runuser","-u",users[1],"--","test","-w",str(rb)]).returncode != 0
            old = heartbeat()["received_at"]
            run("systemctl","stop",units[0])
            time.sleep(5)
            assert pid(1)==first
            run("systemctl","start",units[0])
            wait(lambda: (h:=heartbeat()) and h["received_at"]>old)
            assert pid(1)==first
            run("systemctl","restart",units[1])
            wait(lambda: pid(1) not in (0,first) and heartbeat())
            operator("--relay-revoke",node,1)
            wait(lambda: pid(1)==0)
            time.sleep(6)
            assert pid(1)==0 and run("systemctl","show","-p","Result","--value",units[1])=="exit-code"
            logs=run("journalctl","-u",units[1],"--no-pager","-o","cat")
            assert token not in logs
            evidence.parent.mkdir(parents=True,exist_ok=True)
            evidence.write_text(json.dumps(dict(real_systemd_relay=True,tls_heartbeat=True,distinct_uid=True,
                center_database_isolation=True,immutable_binary=True,center_restart_recovery=True,
                manual_relay_restart=True,revocation_no_restart=True,no_token_in_journal=True),indent=2))
        finally:
            for unit in reversed(units):
                subprocess.run(["systemctl","stop",unit],check=False,timeout=30)
            if proxy is not None:
                proxy.terminate()
                proxy.wait(timeout=10)
            for path in paths:
                path.unlink(missing_ok=True)
            run("systemctl","daemon-reload")
            for u,state in zip(users,states):
                if u in created:
                    shutil.rmtree(state,ignore_errors=True)
                    run("userdel",u)

if __name__ == "__main__":
    main()
