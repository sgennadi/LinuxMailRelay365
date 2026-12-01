"""Acceptance bundle refuses skipped VM, stale run, and altered payload."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lab", ROOT / "scripts/verify-lab-artifact.py")
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
SHA = "a" * 40


def pages():
    return [{"jobs": [dict(name=name, id=i + 1, head_sha=SHA, run_id=10,
                           run_attempt=1, status="completed", conclusion="success")
                      for i, name in enumerate(L.REQUIRED)]}]


def build(root):
    lines = [L.STATUS]
    (root / "release-candidates").mkdir(parents=True)
    for arch in L.ARCHES:
        d = root / arch
        d.mkdir()
        exe = d / "LinuxMailRelay365.exe"
        exe.write_bytes(arch.encode("ascii"))
        archive = root / "release-candidates" / ("LinuxMailRelay365-" + arch + ".zip")
        with ZipFile(archive, "w") as z:
            z.write(exe, exe.name)
        for p in (exe, archive):
            lines.append(arch + " " + p.name + " sha256:" + hashlib.sha256(p.read_bytes()).hexdigest())
    (root / "preview-artifact-digests.txt").write_text("\n".join(lines) + "\n")


class LabArtifactTests(unittest.TestCase):
    def test_exact_vm_jobs_required(self):
        self.assertEqual(len(L.verify_jobs(pages(), SHA, 10, 1)), len(L.REQUIRED))
        for field, value in (("conclusion", "skipped"), ("head_sha", "b" * 40),
                             ("run_id", 11), ("run_attempt", 2), ("status", "queued")):
            bad = pages()
            bad[0]["jobs"][-1][field] = value
            with self.assertRaises(ValueError):
                L.verify_jobs(bad, SHA, 10, 1)
        for duplicate in (False, True):
            bad = pages()
            last = bad[0]["jobs"].pop()
            if duplicate:
                bad[0]["jobs"].extend([last, last])
            with self.assertRaises(ValueError):
                L.verify_jobs(bad, SHA, 10, 1)

    def test_bundle_scope_and_tamper_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            root, out = Path(d) / "input", Path(d) / "output"
            build(root)
            record = L.assemble(root, out, pages(), SHA, 10, 1, "owner/repo")
            self.assertEqual(json.loads((out / "lab-acceptance.json").read_text()), record)
            for key in ("production_ready", "live_m365_verified", "physical_tpm_verified",
                        "hardware_gui_verified"):
                self.assertIs(record[key], False)
            self.assertEqual(len(list(out.glob("*.zip"))), 2)
            bad = root / "win-x64" / "LinuxMailRelay365.exe"
            bad.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                L.assemble(root, Path(d) / "refused", pages(), SHA, 10, 1, "owner/repo")
            self.assertFalse((Path(d) / "refused").exists())

    def test_recomputed_zip_digest_cannot_hide_foreign_payload(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            # build() expects a not-yet-created release-candidates directory.
            build(root)
            p = root / "release-candidates/LinuxMailRelay365-win-x64.zip"
            old = hashlib.sha256(p.read_bytes()).hexdigest()
            with ZipFile(p, "w") as z:
                z.writestr("LinuxMailRelay365.exe", b"xxxxxxx")
            manifest = root / "preview-artifact-digests.txt"
            manifest.write_text(manifest.read_text().replace(old, hashlib.sha256(p.read_bytes()).hexdigest()))
            with self.assertRaises(ValueError):
                L.verify_payload(root)

    def test_workflow_gates_upload(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        job = ci.split("  verified-lab-artifact:", 1)[1].split(
            "\n  primary-tpm-broker-interrupted-recovery-vm:", 1)[0]
        self.assertIn("      - primary-mailbox-test-readiness-vm", job)
        self.assertIn("      - windows-build", job)
        self.assertIn("      - primary-tpm-broker-package", job)
        self.assertIn("/attempts/$GITHUB_RUN_ATTEMPT/jobs", job)
        self.assertLess(job.index("scripts/verify-lab-artifact.py"), job.index("actions/upload-artifact"))
        self.assertNotIn("continue-on-error", job)
        self.assertNotIn("gh release create", job)


if __name__ == "__main__":
    unittest.main()
