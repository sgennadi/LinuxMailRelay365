"""Verify the native candidate workflow cannot silently skip acceptance."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class NativeBrokerInstallContractTests(unittest.TestCase):
    def test_workflow_runs_only_explicit_disposable_candidate(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        fixture = (ROOT / "tests/rocky_vm_primary_broker_install.py").read_text()
        self.assertIn("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE: " +
                      "${{ github.ref_name == 'feature/primary-tpm-broker-protocol' || github.ref_name == 'feature/primary-tpm-broker-native-cutover' || github.ref_name == 'feature/primary-tpm-broker-integrated-acceptance' }}", workflow)
        self.assertIn("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE=true timeout 1200", shell)
        for marker in ("REVIEW=verified", "APPLY=all_seven_native_stages",
                       "PS256=verified_startup", "RESTART=new_verified_invocation",
                       "ROLLBACK=all_seven_native_stages", "BASELINE=restored",
                       "CLOUD_TESTED=no", "REBOOT_TESTED=no", "PHYSICAL_TPM_TESTED=no"):
            full = "LMR365_BROKER_INSTALL_" + marker
            self.assertIn("'" + full + "'", shell)
            self.assertIn(full, fixture)
        self.assertIn('F.disposable()', fixture)
        self.assertIn("coordinator.apply(journal, approved, C.tx.APPLY)", fixture)
        self.assertIn("coordinator.rollback(journal, approved, C.tx.ROLLBACK)", fixture)
        self.assertNotIn("setenforce", fixture)


    def test_native_cutover_requires_offline_ipc_and_original_route_restoration(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        fixture = (ROOT / "tests/rocky_vm_primary_broker_cutover.py").read_text()
        self.assertIn("LMR365_KVM_TPM_BROKER_CUTOVER_ACCEPTANCE: " +
                      "${{ github.ref_name == 'feature/primary-tpm-broker-native-cutover' || github.ref_name == 'feature/primary-tpm-broker-integrated-acceptance' }}", workflow)
        for marker in ("POLICY=read_enforcing_no_tpm_or_setenforce",
                       "ENFORCE_NAMESPACE=visible_to_root",
                       "REVIEW=verified", "APPLY=exact_client_and_master",
                       "IPC=confined_local_ps256", "QUEUE=correlated_and_empty",
                       "ROLLBACK=exact_route_and_client", "BASELINE=restored",
                       "CLOUD_TESTED=no"):
            full = "LMR365_BROKER_CUTOVER_" + marker
            self.assertIn("'" + full + "'", shell)
            self.assertIn(full, fixture)
        self.assertIn('b"--signing-check"', fixture)
        self.assertIn("core.apply(approval, C.APPLY)", fixture)
        self.assertIn("core.restore(approval, C.RESTORE)", fixture)
        self.assertIn("F.disposable()", fixture)
        self.assertIn('not rules("security_t", "security", "setenforce")', fixture)
        self.assertIn('not rules("tpm_device_t", "chr_file", perm)', fixture)
        self.assertNotIn('"/usr/sbin/setenforce"', fixture)
        self.assertNotIn('"/usr/bin/setenforce"', fixture)


    def test_real_reboot_is_separately_gated_and_requires_fresh_receipts(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        fixture = (ROOT / "tests/rocky_vm_primary_broker_reboot.py").read_text()
        self.assertIn("  kvm-native-tpm-broker-reboot:", workflow)
        self.assertIn("github.ref_name == 'feature/primary-tpm-broker-integrated-acceptance'", workflow)
        reboot_job = workflow.split("  kvm-native-tpm-broker-reboot:", 1)[1]
        self.assertIn("LMR365_KVM_TPM_BROKER_REBOOT_ACCEPTANCE: 'true'", reboot_job)
        self.assertIn("LMR365_KVM_TPM_BROKER_CUTOVER_ACCEPTANCE: 'false'", reboot_job)
        self.assertIn("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE: 'true'", reboot_job)
        self.assertIn("LMR365_BROKER_ACCEPTANCE_MODES_CONFLICT", shell)
        self.assertIn("ROOT = Path(\"/var/lib/lmr365-disposable-broker-reboot\")", fixture)
        self.assertIn("sudo systemctl reboot", shell)
        self.assertIn('test "$new_boot" != "$old_boot"', shell)
        self.assertIn("B.native_assess(journal, proof[\"approval\"], exclusive)", fixture)
        self.assertNotIn('["start", A.UNIT]', fixture)
        self.assertNotIn('["restart", A.UNIT]', fixture)
        for marker in ("BOOT=changed", "AUTOSTART=current_boot_ps256",
                       "DEVICE=verified_udev_dac", "JOURNAL=unchanged",
                       "POSTFIX=stopped_unchanged", "ROLLBACK_SUPPORTED=no",
                       "CLOUD_TESTED=no", "PHYSICAL_TPM_TESTED=no"):
            full = "LMR365_BROKER_REBOOT_" + marker
            self.assertIn("'" + full + "'", shell)
            self.assertIn(full, fixture)


    def test_three_boot_rollback_preserves_preinstall_udev_baseline(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        fixture = (ROOT / "tests/rocky_vm_primary_broker_reboot.py").read_text()
        install = (ROOT / "tests/rocky_vm_primary_broker_install.py").read_text()
        self.assertIn("LMR365_KVM_TPM_BROKER_REBOOT_ROLLBACK_ACCEPTANCE: " +
                      "${{ github.ref_name == 'feature/primary-tpm-broker-reboot-native-rollback' }}",
                      workflow)
        self.assertIn('LMR365_KVM_TPM_BROKER_REBOOT_ROLLBACK_ACCEPTANCE="$3"', shell)
        self.assertIn('if os.environ.get(reboot_fixture.ROLLBACK_GATE) == "true":', install)
        self.assertIn("reboot_fixture.provision_baseline(F, C, exclusive)", install)
        self.assertIn('BASELINE_RULE = "98-lmr365-ci-baseline-tpmrm.rules"', fixture)
        self.assertIn('SUBSYSTEM=="tpmrm", KERNEL=="tpmrm0"', fixture)
        self.assertIn('C.tx.digest(restored_rules) == proof["baseline_udev"]', fixture)
        for receipt in ("LMR365_BROKER_REBOOT_PREINSTALL_DAC=fixture_udev_rule",
                        "LMR365_BROKER_REBOOT_ROLLBACK_SEALED=third_boot_audit",
                        "LMR365_BROKER_THIRD_BOOT_DAC=baseline_preserved",
                        "LMR365_BROKER_THIRD_BOOT_HISTORY=unchanged"):
            self.assertIn(receipt, shell)
            self.assertIn(receipt, fixture)
        audit = fixture.split("def verify_restored():", 1)[1]
        self.assertIn("broker_third_boot_baseline_dac_mismatch", audit)
        self.assertNotIn("os.chown(", audit)
        self.assertNotIn("os.chmod(", audit)
        self.assertNotIn("C.udev_command(", audit)
        self.assertNotIn("native_execute(", audit)


if __name__ == "__main__":
    unittest.main()
