namespace LinuxMailRelay365;

// Guidance only. No classification can authorize a remote write.
internal enum PrimaryTpmBrokerWizardPath
{
    ResolveInventory,
    RestoreRouteFirst,
    ReviewInstall,
    ReviewPreparedInstall,
    ReviewInstalled,
    ReviewSameBootRollback,
    ReviewPostRebootRollback,
    ReviewPreparedRecovery,
    InspectInterruptedRecovery,
    ReviewNewBoot,
    VerifyRecordedCompletion
}

internal static class PrimaryTpmBrokerWizardPlan
{
    internal static PrimaryTpmBrokerWizardPath Recommend(PrimaryTpmBrokerInventory i)
    {
        // Protect route/client consumers before any recovery recommendation.
        if(i.Route=="broker" || i.ClientFiles=="present")
            return PrimaryTpmBrokerWizardPath.RestoreRouteFirst;
        if(i.Mode!="enforcing" || i.Route!="legacy" ||
           i.TpmDevice!="present" || i.Service=="unverified" ||
           new[]{i.BrokerFiles,i.ClientFiles,i.UnitFile,i.UdevRule}.Any(x=>x=="unverified") ||
           i.Install=="unverified" || i.Recovery=="unverified")
            return PrimaryTpmBrokerWizardPath.ResolveInventory;

        bool absent=i.BrokerFiles=="absent" && i.ClientFiles=="absent" &&
            i.UnitFile=="absent" && i.UdevRule=="absent" && i.Service=="not_found";
        bool present=i.BrokerFiles=="present" && i.UnitFile=="present" && i.UdevRule=="present";

        if(i.Install=="prepared" && i.Recovery=="not_recorded")
            return i.BootRelation=="different_boot" ? PrimaryTpmBrokerWizardPath.ReviewNewBoot :
                absent && i.BootRelation=="same_boot" ? PrimaryTpmBrokerWizardPath.ReviewPreparedInstall :
                PrimaryTpmBrokerWizardPath.ResolveInventory;
        if(i.Install=="rolled_back" && i.Recovery=="not_recorded")
            return absent ? PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion :
                PrimaryTpmBrokerWizardPath.ResolveInventory;
        if(i.Recovery=="recorded_complete" && i.Install=="installed" &&
           i.BootRelation=="different_boot" && i.Remaining==0)
            return absent ? PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion :
                PrimaryTpmBrokerWizardPath.ResolveInventory;
        if(i.Recovery=="different_boot_review_required")
            return PrimaryTpmBrokerWizardPath.ReviewNewBoot;
        if(i.Recovery=="recorded_prepared" && i.Install=="installed" &&
           i.BootRelation=="different_boot" && i.Remaining==7 && present &&
           i.Service=="active_observed" && i.ClientFiles=="absent")
            return PrimaryTpmBrokerWizardPath.ReviewPreparedRecovery;
        if(i.Recovery is "recorded_pending" or "recorded_in_progress" or "proposal_only" or "recorded_prepared" ||
           i.Install is "install" or "rollback")
            return PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery;
        if(absent && i.Install=="not_at_reserved_path" && i.Recovery=="not_at_reserved_path")
            return PrimaryTpmBrokerWizardPath.ReviewInstall;
        if(!present || i.Install!="installed" || i.Recovery!="not_recorded")
            return PrimaryTpmBrokerWizardPath.ResolveInventory;
        if(i.BootRelation=="different_boot" && i.Service=="active_observed")
            return PrimaryTpmBrokerWizardPath.ReviewPostRebootRollback;
        if(i.BootRelation=="same_boot" && i.Service=="active_observed")
            return PrimaryTpmBrokerWizardPath.ReviewSameBootRollback;
        return PrimaryTpmBrokerWizardPath.ReviewInstalled;
    }

    // First package placement is distinct from any broker/system mutation.
    // Existing prepared or installed journals never authorize replacement.
    internal static bool CanStageCandidate(PrimaryTpmBrokerInventory i) =>
        Recommend(i)==PrimaryTpmBrokerWizardPath.ReviewInstall;

    internal static bool CanReviewMaintenance(PrimaryTpmBrokerInventory i) =>
        Recommend(i) is PrimaryTpmBrokerWizardPath.ReviewInstall or
            PrimaryTpmBrokerWizardPath.ReviewPreparedInstall or PrimaryTpmBrokerWizardPath.ReviewSameBootRollback;

    internal static bool CanReviewSameBootRollback(PrimaryTpmBrokerInventory i) =>
        Recommend(i)==PrimaryTpmBrokerWizardPath.ReviewSameBootRollback;

    internal static bool CanPrepareRecovery(PrimaryTpmBrokerInventory i) =>
        Recommend(i)==PrimaryTpmBrokerWizardPath.ReviewPostRebootRollback &&
        i.ClientFiles=="absent";

    internal static bool CanReviewPreparedRecovery(PrimaryTpmBrokerInventory i) =>
        Recommend(i)==PrimaryTpmBrokerWizardPath.ReviewPreparedRecovery;

    // The generic inventory cannot authorize any mutation or distinguish
    // independent interrupted-recovery siblings. Native review is mandatory.
    internal static bool CanReviewInterruptedNewBoot(PrimaryTpmBrokerInventory i) =>
        Recommend(i)==PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery &&
        (i.Install is "install" or "rollback") && i.BootRelation=="different_boot" &&
        i.Recovery=="not_recorded" && i.ClientFiles=="absent";

    // This receipt describes a live observation, never a persistent approval.
    internal static bool CanMutate(PrimaryTpmBrokerInventory _) => false;

    internal static bool SelfTest()
    {
        var clean=new PrimaryTpmBrokerInventory("enforcing","not_found","legacy",
            "absent","absent","absent","absent","present","not_at_reserved_path","unknown",
            "not_at_reserved_path",null,"fixture");
        var live=clean with { Service="active_observed", BrokerFiles="present",
            UnitFile="present", UdevRule="present", Install="installed",
            BootRelation="same_boot", Recovery="not_recorded" };
        var after=live with { BootRelation="different_boot" };
        var tests=new (PrimaryTpmBrokerInventory,PrimaryTpmBrokerWizardPath)[] {
            (clean,PrimaryTpmBrokerWizardPath.ReviewInstall),
            (clean with {Install="prepared",BootRelation="same_boot",Recovery="not_recorded"},PrimaryTpmBrokerWizardPath.ReviewPreparedInstall),
            (clean with {Install="prepared",BootRelation="different_boot",Recovery="not_recorded"},PrimaryTpmBrokerWizardPath.ReviewNewBoot),
            (live with {Install="prepared"},PrimaryTpmBrokerWizardPath.ResolveInventory),
            (clean with {Install="rolled_back",BootRelation="same_boot",Recovery="not_recorded"},PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion),
            (clean with { Mode="permissive" },PrimaryTpmBrokerWizardPath.ResolveInventory),
            (clean with { TpmDevice="absent" },PrimaryTpmBrokerWizardPath.ResolveInventory),
            (clean with { Route="other" },PrimaryTpmBrokerWizardPath.ResolveInventory),
            (clean with { BrokerFiles="present" },PrimaryTpmBrokerWizardPath.ResolveInventory),
            (live,PrimaryTpmBrokerWizardPath.ReviewSameBootRollback),
            (live with { Service="inactive_or_failed" },PrimaryTpmBrokerWizardPath.ReviewInstalled),
            (after,PrimaryTpmBrokerWizardPath.ReviewPostRebootRollback),
            (after with { Recovery="recorded_prepared", Remaining=7 },PrimaryTpmBrokerWizardPath.ReviewPreparedRecovery),
            (after with { Recovery="recorded_prepared", Remaining=6 },PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery),
            (after with { Recovery="recorded_prepared", Remaining=7, Service="inactive_or_failed" },PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery),
            (after with { Recovery="recorded_prepared", Remaining=7, Route="broker" },PrimaryTpmBrokerWizardPath.RestoreRouteFirst),
            (after with { Recovery="recorded_prepared", Remaining=7, ClientFiles="present" },PrimaryTpmBrokerWizardPath.RestoreRouteFirst),
            (after with { Route="broker" },PrimaryTpmBrokerWizardPath.RestoreRouteFirst),
            (after with { ClientFiles="present" },PrimaryTpmBrokerWizardPath.RestoreRouteFirst),
            (after with { Recovery="recorded_pending", Remaining=5 },PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery),
            (after with { Recovery="proposal_only" },PrimaryTpmBrokerWizardPath.InspectInterruptedRecovery),
            (after with { Recovery="different_boot_review_required", Remaining=3 },PrimaryTpmBrokerWizardPath.ReviewNewBoot),
            (after with { Recovery="recorded_complete", Remaining=0 },PrimaryTpmBrokerWizardPath.ResolveInventory),
            (clean with { Install="installed", BootRelation="different_boot",
                Recovery="recorded_complete", Remaining=0 },PrimaryTpmBrokerWizardPath.VerifyRecordedCompletion),
            (clean with { Recovery="unverified" },PrimaryTpmBrokerWizardPath.ResolveInventory)
        };
        var interrupted=clean with {Install="install",BootRelation="different_boot",Recovery="not_recorded"};
        if(!CanReviewInterruptedNewBoot(interrupted) ||
            !CanReviewInterruptedNewBoot(interrupted with {Install="rollback"}) ||
            CanReviewInterruptedNewBoot(interrupted with {BootRelation="same_boot"}) ||
            CanReviewInterruptedNewBoot(interrupted with {Mode="permissive"}) ||
            CanReviewInterruptedNewBoot(interrupted with {ClientFiles="present"}) ||
            CanReviewInterruptedNewBoot(interrupted with {Recovery="recorded_pending"}) ||
            CanReviewInterruptedNewBoot(after))return false;
        return tests.All(test=>Recommend(test.Item1)==test.Item2 && !CanMutate(test.Item1) &&
            CanStageCandidate(test.Item1)==(test.Item2==PrimaryTpmBrokerWizardPath.ReviewInstall) &&
            CanPrepareRecovery(test.Item1)==(test.Item2==PrimaryTpmBrokerWizardPath.ReviewPostRebootRollback) &&
            CanReviewPreparedRecovery(test.Item1)==(test.Item2==PrimaryTpmBrokerWizardPath.ReviewPreparedRecovery) &&
            CanReviewSameBootRollback(test.Item1)==(test.Item2==PrimaryTpmBrokerWizardPath.ReviewSameBootRollback) &&
            CanReviewMaintenance(test.Item1)==(test.Item2 is PrimaryTpmBrokerWizardPath.ReviewInstall or
                PrimaryTpmBrokerWizardPath.ReviewPreparedInstall or PrimaryTpmBrokerWizardPath.ReviewSameBootRollback));
    }
}
