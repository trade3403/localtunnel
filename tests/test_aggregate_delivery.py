"""Regression: exercise actual artifact download with mocked GitHub metadata and storage."""
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

with patch.dict(os.environ, {"GITHUB_REPOSITORY":"owner/repo", "PR_HEAD":"a"*40,
                            "GITHUB_SHA":"b"*40, "PR_BRANCH":"feature", "GH_TOKEN":"test"}):
    import aggregate_delivery as agg

class DownloadTests(unittest.TestCase):
    def test_redirect_and_digest(self):
        target = "windows-x86_64"
        files = set(agg.names(target, agg.SHA).values()) | {"SHA256SUMS", "delivery-fragment.json", "manifest.json"}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name in files:
                z.writestr(name, b"fixture")
        data = buf.getvalue()
        run = {"id":1, "head_sha":agg.HEAD, "head_branch":agg.BRANCH,
               "event":"pull_request", "head_repository":{"full_name":agg.REPO},
               "status":"completed", "conclusion":"success"}
        artifact = {"id":2, "name":"candidate", "expired":False,
                    "digest":"sha256:"+hashlib.sha256(data).hexdigest(),
                    "workflow_run":{"id":1, "head_sha":agg.HEAD}}
        redirect = urllib.error.HTTPError("https://api.github.com", 302, "redirect",
                                         {"Location":"https://storage.example/zip"}, None)
        with tempfile.TemporaryDirectory() as tmp, patch.object(agg, "get", side_effect=[
                {"workflow_runs":[run]}, {"artifacts":[artifact]}]), patch.object(
                agg.urllib.request, "build_opener") as opener, patch.object(
                agg.urllib.request, "urlopen", return_value=io.BytesIO(data)) as storage:
            opener.return_value.open.side_effect = redirect
            directory = Path(tmp)/"out"
            result = agg.download("workflow.yml", "candidate", target, directory)
            self.assertEqual(result["artifact_id"], 2)
            self.assertEqual(set(p.name for p in directory.iterdir()), files)
            storage.assert_called_once_with("https://storage.example/zip", timeout=120)

if __name__ == "__main__":
    unittest.main()
