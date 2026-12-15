"""Guard GUI updater entry, release versions and publisher restrictions."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAIN = (ROOT / "src/LinuxMailRelay365/MainForm.cs").read_text(encoding="utf-8")
UPDATER = (ROOT / "src/LinuxMailRelay365/SignedPortableUpdater.cs").read_text(encoding="utf-8")
PROJECT = (ROOT / "src/LinuxMailRelay365/LinuxMailRelay365.csproj").read_text(encoding="utf-8")
CHECK = (ROOT / "src/LinuxMailRelay365/UpdateCheck.Fallback.cs").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


class UpdaterPreview25Contracts(unittest.TestCase):
    def test_first_page_updater_needs_no_ssh(self):
        # RC7: clear header control replaces the crowded update card on SSH page.
        # The original diagnostics page retains its full update controls.
        self.assertIn("case 0:\n                RenderConnectionStep(page);", MAIN)
        self.assertEqual(MAIN.count("AddUpdateAccess(page);"), 1)
        self.assertIn("headerUpdateButton.Click += (_, _) => ShowHeaderUpdateMenu();", MAIN)
        self.assertIn('headerUpdateButton.Text = T("Проверить обновления', MAIN)
        self.assertIn("previewUpdates.Checked = false;", MAIN)
        self.assertIn("previewUpdates.Checked = true;", MAIN)
        self.assertIn('RunBusyAsync("update", CheckUpdatesAsync)', MAIN)
        self.assertIn("SignedPortableUpdater.LastUpdateStatus()", MAIN)

    def test_release_and_updater_version_are_consistent(self):
        match = re.search(r"<Version>(0\.1\.1-rc\.[1-9][0-9]*)</Version>", PROJECT)
        self.assertIsNotNone(match)
        expected = match.group(1)
        self.assertIn('internal const string Version = "' + expected + '";', CHECK)
        shared = (ROOT / "src/LinuxMailRelay365/UpdateCheck.cs").read_text(encoding="utf-8")
        self.assertIn('internal const string Version = "' + expected + '";', shared)
        self.assertIn("ExpectedCandidateVersion '" + expected + "'", WORKFLOW)
        # Immutable published RC8 test asset must remain an explicit branch gate.
        self.assertIn("tag='v0.1.1-rc.8'", WORKFLOW)
        self.assertIn("tag='v0.1.0-preview.25'", WORKFLOW)
        self.assertIn("Test-LinuxMailRelay365PreviewUpgrade.ps1", WORKFLOW)

    def test_published_rc18_baseline_rehearsal(self):
        smoke = (ROOT / "scripts/Test-LinuxMailRelay365PreviewUpgrade.ps1").read_text(encoding="utf-8")
        self.assertIn("-SourceTag 'v0.1.1-rc.18'", WORKFLOW)
        self.assertIn("[ValidateSet('v0.1.0-preview.24', 'v0.1.1-rc.18', 'v0.1.1-rc.19', 'v0.1.1-rc.20')]", smoke)
        self.assertIn("d778c2107c88eb5dadfb1b2a105be09bd034843e8f7b9c9bae21c0ad9669ae67", smoke)
        self.assertIn("equal_version_file_replacement_rehearsal_only", smoke)
        self.assertIn("REAL_GUI_AND_HELPER_ACCEPTANCE=NOT_TESTED", smoke)

    def test_rehearsal_has_one_complete_transaction_and_hash_validation(self):
        smoke = (ROOT / "scripts/Test-LinuxMailRelay365PreviewUpgrade.ps1").read_text(encoding="utf-8")
        for marker in (
            "    Assert ($asset.digest -cmatch '^sha256:[a-f0-9]{64}$') 'Missing source-reported SHA256.'",
            "gh release download $SourceTag",
            "PUBLISHED_PREVIEW_TO_CANDIDATE_DISPOSABLE_REPLACEMENT=PASS",
            "CANDIDATE_TO_PUBLISHED_PREVIEW_DISPOSABLE_ROLLBACK=PASS",
            "REAL_GUI_AND_HELPER_ACCEPTANCE=NOT_TESTED",
            "Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue",
        ):
            self.assertEqual(smoke.count(marker), 1, marker)
        self.assertIn("[System.Management.Automation.Language.Parser]::ParseFile", WORKFLOW)
        self.assertIn("$parseError.Extent.StartLineNumber", WORKFLOW)
        self.assertLess(WORKFLOW.index("Parse disposable updater rehearsal before build"),
                        WORKFLOW.index("Build portable single EXE x64"))

    def test_pinned_rc20_to_rc21_transition(self):
        smoke = (ROOT / "scripts/Test-LinuxMailRelay365PreviewUpgrade.ps1").read_text(encoding="utf-8")
        rc20 = smoke.split("if ($SourceTag -ceq 'v0.1.1-rc.20') {", 1)[1].split("    }", 1)[0]
        self.assertIn("sha256:4f0cc4d5f670d6189eae59acaf22f86ef997ec406c018ae378b746fd196085ba", rc20)
        self.assertIn("$ExpectedCandidateVersion -ceq '0.1.1-rc.21'", rc20)
        self.assertLess(smoke.index(rc20), smoke.index("gh release download $SourceTag"))
        self.assertIn("-ExpectedCandidateVersion '0.1.1-rc.21' -SourceTag 'v0.1.1-rc.20'", WORKFLOW)
        self.assertIn("UPDATE_VERSION_TRANSITION=0.1.1-rc.20->0.1.1-rc.21", WORKFLOW)
        self.assertIn("rc21-upgrade-receipt.json", WORKFLOW)

    def test_real_rc20_helper_rehearsal_is_not_a_production_bypass(self):
        native = (ROOT / "scripts/Test-LinuxMailRelay365UpdaterHelper.ps1").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts/Test-LinuxMailRelay365PreviewUpgrade.ps1").read_text(encoding="utf-8")
        for marker in ("RUNNER_ENVIRONMENT", "github-hosted", "New-LocalUser",
                       "WindowsBuiltInRole]::Administrator", "LoadUserProfile = $true",
                       "User.Value -ceq $ExpectedSid", "SpecialFolder]::LocalApplicationData",
                       "--apply-preview-update", "LinuxMailRelay365-UpdateHelper.exe",
                       "UNSIGNED_PREVIEW_UPDATE_INSTALLED", "UNSIGNED_PREVIEW_UPDATE_ROLLED_BACK",
                       "manual-review.hold", "Remove-LocalUser", "FileShare]::None",
                       "FixtureHealthFailure", "return 73;", "NATIVE_HELPER_MANUAL_HOLD=PASS"):
            self.assertIn(marker, native)
        self.assertIn("if ($NativeHelperTest)", smoke)
        self.assertIn("-NativeHelperTest)", WORKFLOW)
        self.assertIn("native_helper_failed_health_rollback = 'PASS'", WORKFLOW)
        self.assertIn("interactive_helper = 'NOT_TESTED'", WORKFLOW)
        self.assertNotIn("GITHUB_ACTIONS", UPDATER)
        self.assertNotIn("FixtureHealthFailure", UPDATER)

    def test_transaction_owns_lock_and_rollback_evidence(self):
        helper = UPDATER.split("internal static int ApplyFromHelper(", 1)[1].split(
            "private static bool TransactionOwnershipSelfTest()", 1)[0]
        self.assertLess(helper.index('rootLease = TryAcquireUpdateLock('),
                        helper.index('targetLease = TryAcquireUpdateLock('))
        self.assertLess(helper.index('targetLease = TryAcquireUpdateLock('),
                        helper.index('transactionStarted = true;'))
        self.assertIn("if (rootLease is null) return 3;", helper)
        self.assertIn("if (targetLease is null) return 3;", helper)
        self.assertIn("if (!transactionStarted) return 2;", helper)
        self.assertIn("approvedOldHash = FileSha256(target);", helper)
        self.assertIn("RestoreApprovedBackup(backup, target, next, approvedOldHash, args[3]);", helper)
        self.assertIn("if (rolledBack && File.Exists(next))", helper)
        self.assertNotIn("FileSha256(backup), FileSha256(target)", helper)
        self.assertNotIn("if (File.Exists(next)) File.Delete(next);", helper)
        self.assertGreater(helper.index("targetLease?.Dispose()"), helper.index("if (rolledBack && File.Exists(next))"))
        self.assertIn("TransactionOwnershipSelfTest() &&", UPDATER)
        self.assertIn("FileMode.CreateNew, FileAccess.Write, FileShare.None", UPDATER)

    def test_preview_does_not_bypass_stable_signature_requirement(self):
        for marker in ("CanInstallPreview", "IsNonElevatedWindowsProcess",
                       "TrustedCandidate", "VerifiedPublisher",
                       "unsignedPreview ? PreviewPublisherMarker : publisher",
                       "MANUAL_REVIEW_REQUIRED", "RejectLinks"):
            self.assertIn(marker, UPDATER)
        self.assertIn("!IsNonElevatedWindowsProcess()", UPDATER)
        # Both install and rollback must use the same verified, bounded retry.
        self.assertIn("ReplaceWithVerifiedSharingRetry(next, target, backup,", UPDATER)
        self.assertIn("ReplaceWithVerifiedSharingRetry(backup, target, next,", UPDATER)
        self.assertIn("File.Replace(source, destination, backup, ignoreMetadataErrors: false)", UPDATER)
        self.assertIn("ex.HResult & 0xffff) is 32 or 33", UPDATER)
        self.assertIn("string.Equals(FileSha256(source), sourceDigest", UPDATER)
        self.assertIn("string.Equals(FileSha256(destination), destinationDigest", UPDATER)
        self.assertNotIn("File.Replace(backup, target, next, ignoreMetadataErrors: false)", UPDATER)
        self.assertNotIn("File.Replace(backup, target, null", UPDATER)


if __name__ == "__main__":
    unittest.main()
