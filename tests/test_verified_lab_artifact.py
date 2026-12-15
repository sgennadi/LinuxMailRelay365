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


def upgrade(root):
    proof = root / "rc21-upgrade-receipt.json"
    proof.write_text(json.dumps({
        "schema": 2, "commit": SHA, "run_id": 10, "run_attempt": 1,
        "candidate_version": L.CANDIDATE_VERSION,
        "candidate_sha256": hashlib.sha256((root / "win-x64/LinuxMailRelay365.exe").read_bytes()).hexdigest(),
        "source_tag": "v0.1.1-rc.20", "source_zip_sha256": L.RC21_SOURCE_SHA,
        "transition": "0.1.1-rc.20->0.1.1-rc.21",
        "replacement": "PASS", "rollback": "PASS",
        "native_helper_standard_user": "PASS", "native_helper_refusal_and_lock": "PASS",
        "native_helper_replacement": "PASS", "native_helper_failed_health_rollback": "PASS",
        "native_helper_manual_hold": "PASS", "interactive_helper": "NOT_TESTED",
    }))
    return proof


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
            proof = upgrade(root)
            record = L.assemble(root, out, pages(), SHA, 10, 1, "owner/repo", proof)
            self.assertEqual(json.loads((out / "lab-acceptance.json").read_text()), record)
            for key in ("production_ready", "live_m365_verified", "physical_tpm_verified",
                        "hardware_gui_verified"):
                self.assertIs(record[key], False)
            self.assertEqual(len(list(out.glob("*.zip"))), 2)
            bad = root / "win-x64" / "LinuxMailRelay365.exe"
            bad.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                L.assemble(root, Path(d) / "refused", pages(), SHA, 10, 1, "owner/repo", proof)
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

    def test_rc21_upgrade_receipt_binds_exact_binary_and_run(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "input"
            build(root)
            proof = upgrade(root)
            good = json.loads(proof.read_text())
            for key, value in (("candidate_sha256", "b"*64),
                               ("source_zip_sha256", "c"*64),
                               ("run_attempt", 2), ("run_id", 11),
                               ("candidate_version", "0.1.1-rc.20"),
                               ("transition", "equal_version_file_replacement_rehearsal_only"),
                               ("rollback", "FAIL"), ("interactive_helper", "PASS"),
                               ("native_helper_standard_user", "SKIPPED"),
                               ("native_helper_refusal_and_lock", "FAIL"),
                               ("native_helper_replacement", "NOT_TESTED"),
                               ("native_helper_failed_health_rollback", "FAIL"),
                               ("native_helper_manual_hold", "FAIL"),
                               ("commit", "d"*40), ("schema", True)):
                proof.write_text(json.dumps(dict(good, **{key:value})))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    L.assemble(root, Path(d) / "refused", pages(), SHA, 10, 1, "owner/repo", proof)
                self.assertFalse((Path(d) / "refused").exists())

    def test_full_rc21_native_gate_inherits_rc20_checks(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        vm = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        caller = ci.split("  primary-mailbox-test-readiness-vm:", 1)[1].split(
            "  verified-lab-artifact:", 1)[0]
        for name in ("queue-acceptance", "client-tls-acceptance",
                     "native-tpm-provider-acceptance", "primary-mailbox-acceptance",
                     "interrupted-tpm-recovery-acceptance"):
            self.assertIn(name + ": true", caller)
        self.assertIn("inputs.native-tpm-provider-acceptance ||", vm)
        self.assertIn("rc14-native-transaction-fast", L.REQUIRED)
        provider = L.GATE + "Rocky 10.3 native OpenSSL TPM2 provider acceptance (swtpm)"
        bad = pages()
        job = next(j for j in bad[0]["jobs"] if j["name"] == provider)
        job["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            L.verify_jobs(bad, SHA, 10, 1)
        boot = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        self.assertIn("LMR365_VM_VTPM_NATIVE_SANDBOX=private_devices_without_bind", boot)

    def test_workflow_gates_upload(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        job = ci.split("  verified-lab-artifact:", 1)[1].split(
            "\n  primary-tpm-broker-interrupted-recovery-vm:", 1)[0]
        self.assertIn("      - primary-mailbox-test-readiness-vm", job)
        self.assertIn("      - windows-build", job)
        self.assertIn("      - rc14-native-transaction-fast", job)
        self.assertIn("--upgrade-receipt out/upgrade-proof/rc21-upgrade-receipt.json", job)
        self.assertIn("      - primary-tpm-broker-package", job)
        self.assertIn("/attempts/$GITHUB_RUN_ATTEMPT/jobs", job)
        self.assertLess(job.index("scripts/verify-lab-artifact.py"), job.index("actions/upload-artifact"))
        self.assertNotIn("continue-on-error", job)
        self.assertNotIn("gh release create", job)


if __name__ == "__main__":
    unittest.main()
