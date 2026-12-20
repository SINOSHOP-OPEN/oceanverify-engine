# -*- coding: utf-8 -*-
"""Independent release replay (identical in every applying repository).

The original execution report is never treated as the answer. This tool obtains
a fixed commit archive, extracts it into a clean directory outside the working
repository, re-runs the public checks there and compares recomputed digests with
the release manifest. Status is MATCH, MISMATCH, INDETERMINATE or BLOCKED;
missing evidence and network failure are never translated into success.
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST_REL = "reports/release/release-manifest.json"
RESULT_REL = "reports/release/replay-result.json"
TOKEN_ENV = "GITHUB_TOKEN"


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key: " + key)
        out[key] = value
    return out


def load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark is not allowed")
    return json.loads(text, object_pairs_hook=_pairs)


def canonical_digest(obj, excluded=()):
    body = {k: v for k, v in obj.items() if k not in excluded}
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class _RedirectWithoutAuth(urllib.request.HTTPRedirectHandler):
    """Drop credentials when GitHub redirects to the codeload host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        if urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc:
            redirected.headers.pop("Authorization", None)
        return redirected


def fetch_tarball(repo, commit, dest):
    token = os.environ.get(TOKEN_ENV)
    headers = {"User-Agent": "oceanverify-release-replay"}
    if token:
        headers["Authorization"] = "Bearer " + token
    url = "https://api.github.com/repos/%s/tarball/%s" % (repo, commit)
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_RedirectWithoutAuth)
    with opener.open(req, timeout=90) as resp:
        with open(dest, "wb") as fh:
            shutil.copyfileobj(resp, fh)


def extract(tarball, workdir):
    with tarfile.open(tarball, "r:*") as tf:
        try:
            tf.extractall(workdir, filter="data")
        except TypeError:
            tf.extractall(workdir)
    roots = [n for n in os.listdir(workdir)
             if os.path.isdir(os.path.join(workdir, n))]
    if len(roots) != 1:
        raise RuntimeError("archive root is not unique: " + repr(roots))
    return os.path.join(workdir, roots[0])


def gate_name(root):
    names = sorted(fn for fn in os.listdir(root)
                   if re.fullmatch(r"gate[_a-zA-Z0-9]*\.py", fn))
    if len(names) != 1:
        return None
    return names[0]


def run(root, command):
    try:
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=600)
        return {"command": " ".join(command), "exit": result.returncode,
                "tail_sha256": hashlib.sha256(result.stdout[-500:].encode("utf-8")).hexdigest()}
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return {"command": " ".join(command), "exit": None,
                "tail_sha256": hashlib.sha256(str(exc).encode("utf-8")).hexdigest()}


def main():
    argv = sys.argv[1:]
    tarball = None
    if "--tarball" in argv:
        idx = argv.index("--tarball")
        if idx + 1 >= len(argv):
            print("TARBALL_PATH_MISSING")
            return 1
        tarball = argv[idx + 1]

    mpath = os.path.join(BASE, MANIFEST_REL.replace("/", os.sep))
    if not os.path.isfile(mpath):
        print("RELEASE_MANIFEST_MISSING")
        return 1
    try:
        manifest = load(mpath)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("RELEASE_MANIFEST_UNPARSEABLE", exc)
        return 1
    repo = manifest.get("repository")
    commit = manifest.get("release_commit")
    if not re.fullmatch(r"[0-9a-f]{40}", str(commit)):
        print("RELEASE_COMMIT_INVALID", str(commit)[:16])
        return 1

    status = "MISMATCH"
    archive_ok = True
    checks = []
    digests = {}
    workdir = tempfile.mkdtemp(prefix="oceanverify-replay-")
    try:
        archive = tarball or os.path.join(workdir, "release.tar.gz")
        if not tarball:
            try:
                fetch_tarball(repo, commit, archive)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                print("ARCHIVE_UNREACHABLE", str(exc)[:200])
                status = "INDETERMINATE"
            else:
                if sha(archive) != manifest.get("archive_sha256"):
                    archive_ok = False
                    digests["archive_sha256"] = sha(archive)
                    status = "MISMATCH"
        if status != "INDETERMINATE":
            try:
                root = extract(archive, workdir)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                print("ARCHIVE_EXTRACT_FAILED", str(exc)[:200])
                status = "INDETERMINATE"
            else:
                gname = gate_name(root)
                if not gname:
                    status = "BLOCKED"
                else:
                    commands = [
                        [sys.executable, gname],
                        [sys.executable, "tools/contract_conformance.py", "--check-report"],
                        [sys.executable, "tools/verify_contract_version.py", "--offline"],
                        [sys.executable, "tools/verify_fixture_baseline.py"],
                        [sys.executable, "tools/verify_tool_integrity.py"],
                        [sys.executable, "tools/verify_conformance.py"],
                    ]
                    if "engine" in str(repo):
                        commands.append([sys.executable, "-m", "pytest", "-q"])
                    for command in commands:
                        item = run(root, command)
                        checks.append(item)
                        if item["exit"] is None:
                            status = "INDETERMINATE"
                        elif item["exit"] != 0:
                            status = "MISMATCH"
                    for rel, expect_key in (
                        ("standards/public-risk-rule-contract.json", "contract_sha256"),
                        ("tests/contract-fixtures/fixture_baseline.lock.json", "fixture_baseline_sha256"),
                        ("reports/release/conformance-payload.json", "conformance_payload_sha256"),
                    ):
                        path = os.path.join(root, rel.replace("/", os.sep))
                        if not os.path.isfile(path):
                            digests[expect_key] = "MISSING"
                            status = "MISMATCH"
                        else:
                            if expect_key == "contract_sha256":
                                actual = canonical_digest(load(path), ("canonical_sha256",))
                            elif expect_key == "fixture_baseline_sha256":
                                actual = canonical_digest(load(path),
                                                          ("canonical_sha256", "release_commit"))
                            elif expect_key == "conformance_payload_sha256":
                                actual = canonical_digest(load(path),
                                                          ("conformance_payload_sha256",))
                            else:
                                actual = sha(path)
                            digests[expect_key] = actual
                            want = manifest.get("expected_digests", {}).get(expect_key)
                            if want and actual != want:
                                status = "MISMATCH"
                    if status == "MISMATCH" and any(c["exit"] is None for c in checks):
                        status = "INDETERMINATE"
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if status == "MISMATCH":
        expected = manifest.get("expected_digests", {})
        all_ok = (archive_ok
                  and checks and all(item["exit"] == 0 for item in checks)
                  and all(digests.get(key) == value for key, value in expected.items()
                          if key in digests)
                  and all(value != "MISSING" for value in digests.values()))
        if all_ok:
            status = "MATCH"

    result = {
        "report_type": "REPLAY_RESULT",
        "repository": repo,
        "release_commit": commit,
        "status": status,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        "checks": checks,
        "recomputed_digests": digests,
    }
    out = os.path.join(BASE, RESULT_REL.replace("/", os.sep))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    print("REPLAY_STATUS=" + status)
    return 0 if status == "MATCH" else (1 if status == "INDETERMINATE" else 2)


if __name__ == "__main__":
    sys.exit(main())
