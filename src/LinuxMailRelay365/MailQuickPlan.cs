namespace LinuxMailRelay365;

// An explicit operator action may copy a recommendation into the local plan.
// A recommendation is NOT authorization, a tenant inventory, or a deployment.
internal sealed record MailQuickPlan(string Scenario,int Mode)
{
    internal static MailQuickPlan? Recommend(MailServerDiscoveryDecision discovery,
        bool? isolatedDetected,string source,string recipients,string destination,bool multiMailbox,
        IReadOnlyList<MailFlowIntent.MailOption> options)
    {
        // Conservative first scope: a positively identified active Postfix,
        // no isolated instance, no public/ambiguous/unsafe configuration.
        // Foreign MTA, clean host, unknown audiences and mixed workloads need
        // their own review; never silently choose a replacement or a rebuild.
        if(destination!=MailFlowIntent.TargetM365 || isolatedDetected!=false ||
           discovery.Code!="postfix_active" || discovery.ManualReviewRequired ||
           recipients is not ("internal-only" or "external-needed") ||
           source is not (MailFlowIntent.Local or MailFlowIntent.Jobs or MailFlowIntent.Smtp))
            return null;
        var advice=MailDeliveryAdvisor.Assess(recipients,discovery,isolatedDetected);
        if(advice.RequiresReview || advice.SuggestedMode is not int mode ||
            MailDeliveryAdvisor.ConflictsWithRecipients(recipients,mode)) return null;
        var expected=source==MailFlowIntent.Smtp?MailScenarioPlanner.Isolated:MailScenarioPlanner.ReplaceRelay;
        var ranked=options.Where(x=>x.Preferred&&x.Enabled).ToArray();
        if(ranked.Length!=1 || ranked[0].Code!=expected ||
            ranked[0].RequiresSeparatePort!=(expected==MailScenarioPlanner.Isolated)) return null;
        // Do not recommend an isolated relay to local sendmail/pickup users.
        // Primary Direct Send does not yet have the guided apply path used by
        // isolated Direct Send. Leave that choice to the operator.
        if(expected==MailScenarioPlanner.ReplaceRelay &&
           (mode!=0 || multiMailbox)) return null;
        return new(expected,mode);
    }

    internal static bool SelfTest()
    {
        var safe=new MailServerDiscoveryDecision("postfix_active",true,false);
        var risky=new MailServerDiscoveryDecision("postfix_active",true,true);
        var unknown=new MailServerDiscoveryDecision("not_verified",false,true);
        var replace=new MailFlowIntent.MailOption(MailScenarioPlanner.ReplaceRelay,"","","",true,true,false);
        var isolated=new MailFlowIntent.MailOption(MailScenarioPlanner.Isolated,"","","",true,true,true);
        var rebuild=new MailFlowIntent.MailOption(MailScenarioPlanner.Rebuild,"","","",true,true,false);
        MailQuickPlan? Check(MailServerDiscoveryDecision d,bool? i,string s,string r,
            string target,bool multi,params MailFlowIntent.MailOption[] choices) =>
            Recommend(d,i,s,r,target,multi,choices);
        const string m365=MailFlowIntent.TargetM365, ext="external-needed", inside="internal-only";
        return Check(safe,false,MailFlowIntent.Local,ext,m365,false,replace)==new MailQuickPlan(MailScenarioPlanner.ReplaceRelay,0) &&
            Check(safe,false,MailFlowIntent.Jobs,ext,m365,false,replace)==new MailQuickPlan(MailScenarioPlanner.ReplaceRelay,0) &&
            Check(safe,false,MailFlowIntent.Smtp,inside,m365,false,isolated)==new MailQuickPlan(MailScenarioPlanner.Isolated,2) &&
            Check(safe,false,MailFlowIntent.Smtp,ext,m365,true,isolated)==new MailQuickPlan(MailScenarioPlanner.Isolated,0) &&
            Check(safe,false,MailFlowIntent.Local,inside,m365,false,replace) is null &&
            Check(safe,false,MailFlowIntent.Local,ext,m365,true,replace) is null &&
            Check(safe,false,MailFlowIntent.Mixed,ext,m365,false,isolated) is null &&
            Check(safe,false,MailFlowIntent.Unknown,ext,m365,false,replace) is null &&
            Check(safe,false,MailFlowIntent.Local,"unknown",m365,false,replace) is null &&
            Check(safe,true,MailFlowIntent.Local,ext,m365,false,replace) is null &&
            Check(safe,null,MailFlowIntent.Local,ext,m365,false,replace) is null &&
            Check(risky,false,MailFlowIntent.Local,ext,m365,false,replace) is null &&
            Check(unknown,false,MailFlowIntent.Local,ext,m365,false,replace) is null &&
            Check(safe,false,MailFlowIntent.Local,ext,MailFlowIntent.TargetGmail,false,replace) is null &&
            Check(safe,false,MailFlowIntent.Local,ext,m365,false,replace,isolated) is null &&
            Check(safe,false,MailFlowIntent.Local,ext,m365,false,rebuild) is null &&
            Check(safe,false,MailFlowIntent.Local,ext,m365,false,replace with {Enabled=false}) is null;
    }
}
