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

    def test_native_recovery_requires_three_boots_and_durable_fixture_baseline(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        fixture = (ROOT / "tests/rocky_vm_primary_broker_recovery.py").read_text()
        install = (ROOT / "tests/rocky_vm_primary_broker_install.py").read_text()
        self.assertIn("LMR365_KVM_TPM_BROKER_RECOVERY_ACCEPTANCE: " +
                      "${{ github.ref_name == 'feature/primary-tpm-broker-reboot-native-acceptance' || github.ref_name == 'feature/primary-tpm-broker-recovery-prepared-review' || inputs.interrupted-tpm-recovery-acceptance }}", workflow)
        self.assertIn('test "$third_boot" != "$second_boot"', shell)
        self.assertIn('test "$third_boot" != "$old_boot"', shell)
        self.assertIn('recovery_fixture.baseline_rule(F, C, D, before_device)', install)
        self.assertIn('98-lmr365-fixture-tpm-baseline.rules', fixture)
        self.assertIn('J.native_prepare(', fixture)
        self.assertIn('N.execute_native(', fixture)
        self.assertIn('again["progressed"] is False', fixture)
        self.assertIn('recovery.read()', fixture)
        self.assertIn('"boot_mismatch" in str(exc)', fixture)
        for marker in (
            "BASELINE_RULE=explicit_fixture_only", "REVIEW=separate_native_target",
            "PREPARE=durable_reverse_journal", "EXECUTE=all_seven_native_stages",
            "CURRENT_DAC=exact_reviewed_node", "IDEMPOTENT=verified", "HISTORY=unchanged",
            "PREPARED_THIRD_BOOT=durable_receipt", "THIRD_BOOT=changed",
            "FUTURE_DAC=fixture_rule_verified",
            "BASELINE=broker_absent_policy_identity_queue_unchanged",
            "OLD_APPROVAL=refused", "CLOUD_TESTED=no", "PHYSICAL_TPM_TESTED=no"):
            full = "LMR365_BROKER_RECOVERY_" + marker
            self.assertIn("'" + full + "'", shell)
            self.assertIn(full, fixture)
        third = fixture.split("def verify_third():", 1)[1]
        self.assertNotIn("os.chown(", third)
        self.assertNotIn("os.chmod(", third)
        self.assertNotIn('"--action=change"', third)
        self.assertNotIn('N.execute_native(', third)

    def test_managed_install_requires_native_library_and_distinct_vm_markers(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        fixture = (ROOT / "tests/rocky_vm_primary_broker_install.py").read_text()
        job = workflow.split("  kvm-native-tpm-broker-managed-install:",1)[1]
        self.assertIn("github.ref_name == 'feature/primary-tpm-broker-managed-install-acceptance'",job)
        self.assertIn("LMR365_KVM_TPM_BROKER_MANAGED_INSTALL_ACCEPTANCE: 'true'",job)
        for action in ("prepare","apply","rollback"):
            self.assertIn('I.run("' + action + '"',fixture)
        self.assertIn("M.native_session(",fixture)
        self.assertIn('I.verify_binding(record, binding)',fixture)
        for marker in ("FOREIGN_TPM=refused","CONCURRENT=refused",
                       "PREPARED_REVIEW=seven_native_baselines_verified",
                       "PACKAGE=verified_fixed_path","IDS=native_candidates","PREPARE_WRAPPER=verified",
                       "APPLY_WRAPPER=verified","INSTALLED_REVIEW=seven_native_stages_verified",
                       "ROLLBACK_WRAPPER=verified",
                       "PREPARE=durable_no_host_change","WRONG_APPROVAL=refused",
                       "APPLY=all_seven_native_stages","PS256=verified_startup",
                       "REPEAT_APPLY=refused","ROLLBACK=all_seven_native_stages",
                       "HISTORY=unchanged_idempotent","BASELINE=restored",
                       "CLOUD_TESTED=no","PHYSICAL_TPM_TESTED=no"):
            full="LMR365_BROKER_MANAGED_"+marker
            self.assertIn(full,fixture)
            self.assertIn("'" + full + "'",shell)


    def test_managed_recovery_requires_actual_package_commands_and_three_boots(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        recovery = (ROOT / "tests/rocky_vm_primary_broker_recovery.py").read_text()
        install = (ROOT / "tests/rocky_vm_primary_broker_install.py").read_text()
        boot = (ROOT / "tests/rocky_vm_primary_broker_reboot.py").read_text()
        self.assertIn("LMR365_KVM_TPM_BROKER_MANAGED_INSTALL_ACCEPTANCE: " +
                      "${{ github.ref_name == 'feature/primary-tpm-broker-recovery-prepared-review' || inputs.interrupted-tpm-recovery-acceptance }}",
                      workflow)
        self.assertIn("Boot.prepare_directory()", install)
        self.assertIn("proof_fd=proof_fd", install)
        self.assertIn("return I.ROOT", boot)
        self.assertIn("C.files.open_trusted_directory(Boot.journal_root())", recovery)
        managed = recovery.split("def run_managed():", 1)[1].split("def package_verifier():", 1)[0]
        for name in ("reboot_review", "recovery_prepare", "recovery_prepared_review", "recovery_execute"):
            self.assertIn("P." + name + "(", managed)
        self.assertIn("P.verify(package_fd, expected)", managed)
        self.assertIn('cursor["revision"] == 0', managed)
        self.assertIn("I.execute_reboot(*args", managed)
        self.assertIn("managed_proof(C, F, I, journal, proof_fd)", managed)
        self.assertNotIn("N.execute_native(", managed)
        for marker in ("RECOVERY_PREPARED_REVIEW=verified", "RECOVERY_REPEAT=refused",
                       "RECOVERY_WRONG_DIGEST=refused"):
            full = "LMR365_BROKER_MANAGED_" + marker
            self.assertIn(full, managed)
            self.assertIn("'" + full + "'", shell)
        self.assertIn('print("LMR365_BROKER_MANAGED_REBOOT="+("interrupted_fixed_package" if interrupted else "installed_fixed_package")', install)
        self.assertIn("'LMR365_BROKER_MANAGED_REBOOT=installed_fixed_package'", shell)
        self.assertIn('test "$third_boot" != "$second_boot"', shell)
        self.assertIn('test "$third_boot" != "$old_boot"', shell)


    def test_interrupted_recovery_requires_same_commit_vm_and_real_process_exits(self):
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        shell = (ROOT / "tests/rocky_vm_boot_enforcing.sh").read_text()
        install = (ROOT / "tests/rocky_vm_primary_broker_install.py").read_text()
        boot = (ROOT / "tests/rocky_vm_primary_broker_reboot.py").read_text()
        recovery = (ROOT / "tests/rocky_vm_primary_broker_recovery.py").read_text()
        branch = "feature/primary-tpm-broker-interrupted-recovery-executor"
        caller = ci.split("  primary-tpm-broker-interrupted-recovery-vm:",1)[1].split("\n  rc19-queue-enforcing-vm:",1)[0]
        self.assertIn("github.ref == 'refs/heads/"+branch+"'", caller)
        self.assertIn("github.event.pull_request.head.ref == '"+branch+"'", caller)
        self.assertIn("uses: ./.github/workflows/rocky-enforcing-vm.yml", caller)
        self.assertIn("interrupted-tpm-recovery-acceptance: true", caller)
        self.assertNotIn("continue-on-error", caller)
        definition = workflow.split("  workflow_call:",1)[1].split("\npermissions:",1)[0]
        self.assertIn("interrupted-tpm-recovery-acceptance:", definition)
        self.assertIn("type: boolean", definition)
        self.assertIn("default: false", definition)
        job = workflow.split("  kvm-native-tpm-broker-reboot:",1)[1].split("  kvm-native-tpm-broker-managed-install:",1)[0]
        self.assertIn("|| inputs.interrupted-tpm-recovery-acceptance", job)
        self.assertIn("LMR365_KVM_TPM_BROKER_INTERRUPTED_RECOVERY_ACCEPTANCE: ${{ inputs.interrupted-tpm-recovery-acceptance }}", job)
        self.assertIn("LMR365_KVM_TPM_BROKER_RECOVERY_ACCEPTANCE:", job)
        self.assertIn("LMR365_KVM_TPM_BROKER_MANAGED_INSTALL_ACCEPTANCE:", job)
        self.assertIn("run: bash tests/rocky_vm_boot_enforcing.sh", job)
        self.assertNotIn("continue-on-error", job)
        for marker, source in (
            ("INSTALL=exit_before_terminal_marker", install),
            ("REBOOT=original_cursor_unchanged", boot),
            ("RECOVERY=exit_after_native_inverse", recovery),
            ("PENDING=already_restored", recovery),
            ("RESUME=remaining_six_native_stages", recovery)):
            full = "LMR365_BROKER_INTERRUPTED_"+marker
            self.assertIn(full, source)
            self.assertIn("'"+full+"'", shell)
        self.assertIn("os._exit(71)", install)
        self.assertIn("os._exit(72)", recovery)
        self.assertIn('exc.returncode==72', recovery)
        self.assertIn("P.execute_prepared_interrupted_recovery(", recovery)
        self.assertIn("P.progress_interrupted_recovery(", recovery)
        self.assertIn('pe["pending_position"]=="before"', recovery)
        self.assertIn('terminal["resume_supported"] is False', recovery)
        self.assertIn('test "$third_boot" != "$second_boot"', shell)
        self.assertIn('test "$third_boot" != "$old_boot"', shell)
        third = recovery.split("def verify_interrupted_third():",1)[1].split("def verify_third():",1)[0]
        self.assertNotIn("os.chown(", third)
        self.assertNotIn("os.chmod(", third)
        self.assertNotIn("setenforce", third)


    def test_integrated_readiness_requires_mailbox_and_tpm_on_same_commit(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        workflow = (ROOT / ".github/workflows/rocky-enforcing-vm.yml").read_text()
        branch = "feature/primary-postfix-m365-test-readiness"
        caller = ci.split("  primary-mailbox-test-readiness-vm:", 1)[1].split(
            "\n  primary-tpm-broker-interrupted-recovery-vm:", 1)[0]
        self.assertIn("github.ref == 'refs/heads/" + branch + "'", caller)
        self.assertIn("github.event.pull_request.head.ref == '" + branch + "'", caller)
        self.assertIn("uses: ./.github/workflows/rocky-enforcing-vm.yml", caller)
        self.assertIn("primary-mailbox-acceptance: true", caller)
        self.assertIn("interrupted-tpm-recovery-acceptance: true", caller)
        self.assertNotIn("continue-on-error", caller)
        self.assertIn("LMR365_KVM_PRIMARY_MAILBOX_ACCEPTANCE: ${{ inputs.primary-mailbox-acceptance ||", workflow)
        reboot = workflow.split("  kvm-native-tpm-broker-reboot:", 1)[1].split(
            "\n  kvm-native-tpm-broker-managed-install:", 1)[0]
        self.assertIn("|| inputs.interrupted-tpm-recovery-acceptance", reboot)
        self.assertIn("LMR365_KVM_TPM_BROKER_INTERRUPTED_RECOVERY_ACCEPTANCE: ${{ inputs.interrupted-tpm-recovery-acceptance }}", reboot)
        self.assertNotIn("continue-on-error", reboot)


if __name__ == "__main__":
    unittest.main()
