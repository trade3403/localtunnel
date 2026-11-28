"""Read-only PR CI artifact aggregation; not a release authorization."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import time
import urllib.request
import zipfile
from delivery_index import combine, names

REPO = os.environ["GITHUB_REPOSITORY"]
HEAD = os.environ["PR_HEAD"]
SHA = os.environ["GITHUB_SHA"]
BRANCH = os.environ["PR_BRANCH"]
TOKEN = os.environ["GH_TOKEN"]
API = "https://api.github.com/repos/" + REPO + "/"
LIMIT = 512 * 1024 * 1024

def request(path):
    return urllib.request.urlopen(urllib.request.Request(API + path, headers={
        "Authorization": "Bearer " + TOKEN, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"}), timeout=60)

def get(path):
    with request(path) as response:
        return json.load(response)

def download(workflow, artifact, target, directory):
    deadline = time.monotonic() + 2400
    while True:
        data = get(f"actions/workflows/{workflow}/runs?event=pull_request&head_sha={HEAD}&per_page=100")
        runs = [r for r in data["workflow_runs"] if r["head_sha"] == HEAD
                and r["head_branch"] == BRANCH and r["event"] == "pull_request"
                and r["head_repository"]["full_name"] == REPO]
        if runs:
            run = max(runs, key=lambda r: r["id"])
            if run["status"] == "completed":
                if run["conclusion"] != "success":
                    raise ValueError("producer failed")
                break
        if time.monotonic() >= deadline:
            raise TimeoutError("producer deadline")
        time.sleep(20)
    data = get(f"actions/runs/{run['id']}/artifacts?per_page=100")
    matches = [a for a in data["artifacts"] if a["name"] == artifact and not a["expired"]]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous artifact")
    a = matches[0]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", a.get("digest", "")):
        raise ValueError("missing platform digest")
    if a["workflow_run"]["id"] != run["id"] or a["workflow_run"]["head_sha"] != HEAD:
        raise ValueError("artifact provenance mismatch")
    directory.mkdir()
    archive = directory.parent / (target + ".zip")
    # Do not forward the GitHub token to the signed storage redirect.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    import urllib.error
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(API + f"actions/artifacts/{a['id']}/zip",
                                headers={"Authorization": "Bearer " + TOKEN})
    try:
        with opener.open(req, timeout=60):
            raise ValueError("expected storage redirect")
    except urllib.error.HTTPError as exc:
        url = exc.headers.get("Location", "")
        if exc.code != 302 or not url.startswith("https://"):
            raise
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(url, timeout=120) as response, archive.open("xb") as out:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > LIMIT:
                raise ValueError("archive too large")
            digest.update(chunk)
            out.write(chunk)
    if "sha256:" + digest.hexdigest() != a["digest"]:
        raise ValueError("artifact archive digest mismatch")
    allowed = set(names(target, SHA).values()) | {"SHA256SUMS", "delivery-fragment.json"}
    allowed |= {"manifest.json"} if target.startswith("windows") else {"packaged-http.json", "packaged-relay.json"}
    with zipfile.ZipFile(archive) as z:
        seen = set()
        total = 0
        for member in z.infolist():
            total += member.file_size
            mode = (member.external_attr >> 16) & 0o170000
            if (member.filename not in allowed or member.filename in seen or member.is_dir()
                    or mode not in (0, stat.S_IFREG) or total > LIMIT):
                raise ValueError("unexpected artifact member")
            seen.add(member.filename)
            with z.open(member) as src, (directory / member.filename).open("xb") as dst:
                shutil.copyfileobj(src, dst)
        if seen != allowed:
            raise ValueError("incomplete artifact")
    return dict(run_id=run["id"], artifact_id=a["id"], archive_digest=a["digest"], target=target)

def main():
    import tempfile
    if not all(re.fullmatch(r"[0-9a-f]{40}", s) for s in (HEAD, SHA)):
        raise ValueError("invalid commit")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        linux, windows = root/"linux", root/"windows"
        evidence = [download("v04-management.yml", "v10-linux-x86_64-unsigned-candidate", "linux-x86_64", linux),
                    download("v03-desktop.yml", "localtunnel-v03-windows-preview", "windows-x86_64", windows)]
        result = combine(linux, windows, SHA)
        result["pr_head"] = HEAD
        result["producer_artifacts"] = evidence
        Path("delivery-index.json").write_text(json.dumps(result, sort_keys=True, indent=2)+"\n")

if __name__ == "__main__":
    main()
