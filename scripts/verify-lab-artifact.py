#!/usr/bin/env python3
"""Assemble an unsigned lab-only artifact after exact-run native acceptance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
from zipfile import ZipFile

GATE = "Same-commit Rocky Enforcing primary mailbox review gate / "
REQUIRED = (
    "linux-tests", "windows-build", "primary-tpm-broker-package", "rc14-native-transaction-fast",
    GATE + "Verify nested KVM availability on GitHub-hosted Ubuntu",
    GATE + "Rocky 10.3 TPM Broker real reboot and conditional recovery (swtpm)",
    GATE + "Rocky 10.3 native OpenSSL TPM2 provider acceptance (swtpm)",
)
ARCHES = ("win-x64", "win-arm64")
STATUS = "STATUS=preview_unsigned_not_for_production"
MAX_EXE = 256 * 1024 * 1024
RC21_SOURCE_SHA = "4f0cc4d5f670d6189eae59acaf22f86ef997ec406c018ae378b746fd196085ba"
CANDIDATE_VERSION = "0.1.1-rc.21"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def verify_jobs(pages, sha, run_id, attempt):
    need(re.fullmatch(r"[0-9a-f]{40}", sha) and run_id > 0 and attempt > 0,
         "invalid run identity")
    need(isinstance(pages, list) and pages and all(
        isinstance(p, dict) and isinstance(p.get("jobs"), list) for p in pages),
        "invalid job pages")
    jobs = [j for p in pages for j in p["jobs"]]
    evidence = {}
    for name in REQUIRED:
        matches = [j for j in jobs if j.get("name") == name]
        need(len(matches) == 1, "missing or duplicate job: " + name)
        j = matches[0]
        need(j.get("head_sha") == sha and j.get("run_id") == run_id and
             j.get("run_attempt") == attempt and j.get("status") == "completed" and
             j.get("conclusion") == "success" and type(j.get("id")) is int and
             j["id"] > 0, "job not verified: " + name)
        evidence[name] = j["id"]
    return evidence


def digest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()


def file_digest(path):
    need(path.is_file() and not path.is_symlink(), "missing regular artifact file")
    with path.open("rb") as f:
        return digest(f)


def verify_payload(root):
    manifest = root / "preview-artifact-digests.txt"
    need(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 4096,
         "invalid digest manifest")
    lines = manifest.read_text(encoding="utf-8-sig").splitlines()
    need(len(lines) == 5 and lines.count(STATUS) == 1, "invalid digest manifest status")
    expected = {}
    for line in lines:
        if line == STATUS:
            continue
        m = re.fullmatch(r"(win-x64|win-arm64) (LinuxMailRelay365[^\s]*) sha256:([0-9a-f]{64})", line)
        need(m is not None, "invalid digest entry")
        arch, name, sha = m.groups()
        need(name in ("LinuxMailRelay365.exe", "LinuxMailRelay365-" + arch + ".zip") and
             (arch, name) not in expected, "unexpected or duplicate digest entry")
        expected[arch, name] = sha
    result = {}
    for arch in ARCHES:
        exe = root / arch / "LinuxMailRelay365.exe"
        archive = root / "release-candidates" / ("LinuxMailRelay365-" + arch + ".zip")
        need(exe.is_file() and 0 < exe.stat().st_size <= MAX_EXE and
             archive.is_file() and 0 < archive.stat().st_size <= MAX_EXE + 1024 * 1024,
             "invalid executable or archive size")
        exe_sha, zip_sha = file_digest(exe), file_digest(archive)
        need(exe_sha == expected.get((arch, exe.name)) and
             zip_sha == expected.get((arch, archive.name)), "artifact digest mismatch")
        with ZipFile(archive) as z:
            entries = z.infolist()
            need(len(entries) == 1 and entries[0].filename == exe.name and
                 entries[0].file_size == exe.stat().st_size and not entries[0].is_dir(),
                 "invalid root executable ZIP")
            with z.open(entries[0]) as f:
                need(digest(f) == exe_sha, "ZIP executable mismatch")
        result[archive.name] = {"sha256": zip_sha, "exe_sha256": exe_sha}
    return result


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate upgrade receipt field")
        result[key] = value
    return result


def verify_upgrade_receipt(path, sha, run_id, attempt, payload):
    need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 8192,
         "invalid RC21 upgrade receipt")
    row = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)
    expected = {
        "schema": 2, "commit": sha, "run_id": run_id, "run_attempt": attempt,
        "candidate_version": CANDIDATE_VERSION,
        "candidate_sha256": payload["LinuxMailRelay365-win-x64.zip"]["exe_sha256"],
        "source_tag": "v0.1.1-rc.20", "source_zip_sha256": RC21_SOURCE_SHA,
        "transition": "0.1.1-rc.20->0.1.1-rc.21",
        "replacement": "PASS", "rollback": "PASS",
        "native_helper_standard_user": "PASS", "native_helper_refusal_and_lock": "PASS",
        "native_helper_replacement": "PASS", "native_helper_failed_health_rollback": "PASS",
        "native_helper_manual_hold": "PASS", "interactive_helper": "NOT_TESTED",
    }
    need(type(row) is dict and set(row) == set(expected) and
         all(type(row[key]) is type(value) and row[key] == value
             for key, value in expected.items()), "RC21 upgrade receipt mismatch")
    return row


def assemble(root, output, pages, sha, run_id, attempt, repository, upgrade_receipt):
    need(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository),
         "invalid repository")
    evidence = verify_jobs(pages, sha, run_id, attempt)
    payload = verify_payload(root)
    upgrade = verify_upgrade_receipt(upgrade_receipt, sha, run_id, attempt, payload)
    need(not output.exists() and not output.is_symlink(), "output already exists")
    output.mkdir(parents=True, exist_ok=False)
    for name, record in payload.items():
        dest = output / name
        shutil.copyfile(root / "release-candidates" / name, dest)
        need(file_digest(dest) == record["sha256"], "output digest mismatch")
    shutil.copyfile(root / "preview-artifact-digests.txt", output / "preview-artifact-digests.txt")
    url = "https://github.com/{}/actions/runs/{}".format(repository, run_id)
    receipt = {
        "schema": 1, "commit": sha, "run_id": run_id, "run_attempt": attempt,
        "run_url": url, "successful_job_ids": evidence, "archives": payload,
        "candidate_version": CANDIDATE_VERSION, "upgrade_rehearsal": upgrade,
        "unsigned": True, "production_ready": False, "live_m365_verified": False,
        "physical_tpm_verified": False, "hardware_gui_verified": False,
        "scope": "disposable lab; native Postfix Enforcing, queue/TLS, native virtual TPM provider and broker recovery",
    }
    (output / "lab-acceptance.json").write_text(
        json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    (output / "START-HERE.txt").write_text(
        "UNSIGNED LAB CANDIDATE - NOT STABLE\n"
        "Commit: " + sha + "\nCI: " + url + " (attempt " + str(attempt) + ")\n"
        "Extract the ZIP for your architecture into a separate test directory.\n"
        "RC21: disposable x64 RC20 replacement and rollback verified.\n"
        "Actual unsigned x64 RC20 helper process: standard-user replacement, refusal, lock,\n"
        "failed-health rollback and manual hold verified in a disposable Windows account.\n"
        "Interactive GUI/download and signed updater remain untested; not a published release.\n"
        "Use a disposable Linux lab with an independent backup. SELinux Enforcing\n"
        "primary offline transaction is experimental and PEM-only.\n"
        "No live tenant AUTH, Microsoft 365 delivery, physical TPM or hardware GUI\n"
        "acceptance is implied. See lab-acceptance.json for exact scope and SHA-256.\n",
        encoding="utf-8")
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("input", "output", "jobs", "upgrade-receipt"):
        p.add_argument("--" + arg, type=Path, required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--run-id", type=int, required=True)
    p.add_argument("--attempt", type=int, required=True)
    p.add_argument("--repository", required=True)
    a = p.parse_args()
    assemble(a.input, a.output, json.loads(a.jobs.read_text(encoding="utf-8")),
             a.sha, a.run_id, a.attempt, a.repository, a.upgrade_receipt)
    print("VERIFIED_UNSIGNED_LAB_ARTIFACT=PASS")


if __name__ == "__main__":
    main()
