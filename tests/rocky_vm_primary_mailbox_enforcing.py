#!/usr/bin/env python3
"""Native SELinux v2 primary Postfix transaction acceptance, disposable VM ONLY.

No real credentials, Microsoft 365 SMTP AUTH or external delivery, policy
installation or weakening. A separate fixture submits one local test to a
CI-only pipe worker for local signing, then restores the original baseline. The disposable fixture may normalize the
original two configuration labels to exact installed policy before review.
Synthetic auth is an explicit
test dependency, never part of the manager's production CLI.
"""
import importlib.util
import json
import os
import pwd
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid

HERE=Path(__file__).resolve().parent
MARKER=Path("/run/lmr365-disposable-primary-mailbox-vm")
BOOT=Path("/proc/sys/kernel/random/boot_id")
MAIL="lmr365-fixture@example.invalid"

def need(ok,reason):
    if not ok:
        raise RuntimeError(reason)

def command(*args):
    return subprocess.run(list(args),check=True,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,timeout=60,
                          env={"LC_ALL":"C","PATH":"/usr/sbin:/usr/bin:/sbin:/bin"}).stdout

def prepare_fixture_labels(C,config,queue,parent):
    """CI-only baseline preparation; never called by the product manager."""
    X,O=C.X,C.O
    O.same_directory(config,O.P.CONFIG)
    O.same_directory(queue,O.P.QUEUE)
    O.same_directory(parent,C.RECOVERY_PARENT)
    O.P.stopped_units()
    O.P.no_postfix_processes()
    O.P.empty_queue(queue)
    need(C.native_selinux_mode()=="enforcing","enforcing_fixture_required")
    before=tuple(X.T.config_file(config,name,0) for name in X.NAMES)
    expected=tuple(C.native_selinux_label("/etc/postfix/"+name,"file") for name in X.NAMES)
    mismatched=[]
    for name,(_,meta),label in zip(X.NAMES,before,expected):
        actual=X.normalized_label(meta["selinux"])
        desired=X.normalized_label(label)
        # Context strings contain no configuration values or identity data.
        print("LMR365_PRIMARY_VM_FIXTURE_LABEL "+name+" actual="+actual.decode("ascii")+
              " expected="+desired.decode("ascii"),flush=True)
        if actual!=desired:
            mismatched.append(name)
    if mismatched:
        # Prove the original refusal before changing even the lab fixture.
        try:
            C.native_selinux_offline(config,queue,parent)
        except X.Refused as error:
            need(str(error)=="selinux_label_policy_mismatch","unexpected_fixture_guard_refusal")
        else:
            raise RuntimeError("mismatched_label_was_accepted")
        need(tuple(X.T.config_file(config,name,0) for name in X.NAMES)==before and
             not (Path(C.RECOVERY_PARENT)/X.BASE).exists(),
             "refused_review_changed_original_configuration")
        print("LMR365_PRIMARY_VM_LABEL_MISMATCH=refused_without_write",flush=True)
        # Normalize only the known test files to installed policy.
        command("/usr/sbin/restorecon","-F",*["/etc/postfix/"+name for name in mismatched])
    else:
        print("LMR365_PRIMARY_VM_LABEL_MISMATCH=not_present",flush=True)
    after=tuple(X.T.config_file(config,name,0) for name in X.NAMES)
    for (old_data,old_meta),(new_data,new_meta),label in zip(before,after,expected):
        need(old_data==new_data and
             {k:v for k,v in old_meta.items() if k!="selinux"}==
             {k:v for k,v in new_meta.items() if k!="selinux"},
             "fixture_normalization_changed_bytes_or_permissions")
        X.same_label(new_meta["selinux"],label)
    O.P.stopped_units()
    O.P.no_postfix_processes()
    O.P.empty_queue(queue)
    need(C.native_selinux_mode()=="enforcing","fixture_enforcement_changed")
    print("LMR365_PRIMARY_VM_FIXTURE_POLICY=exact_context_baseline",flush=True)


def mailbox_fixture_trace(product):
    """Capture only allowlisted scanner events, never message/header values."""
    events=[]
    names={"scan_mailbox","scan_maildir","open_mail_directory","safe_directory",
           "inspect_mail_file","scan_mbox_stream","scan_headers","bounded_line",
           "exact_test_headers"}
    reasons={"scan limit","line or scan limit","incomplete headers","unsupported mbox format",
             "unsafe mailbox directory","unsupported mailbox path","unsafe mailbox file",
             "mailbox changed during read","maildir file limit","maildir changed",
             "maildir replaced","home changed","unsupported mailbox kind",
             "unsupported spool path","spool changed"}
    def add(entry):
        if len(events)<40 and entry not in events:
            events.append(entry)
    def trace(frame,event,arg):
        name=frame.f_code.co_name
        if frame.f_code.co_filename!=product.__file__ or name not in names:
            return None
        if event=="exception":
            _,error,_=arg
            detail="other"
            if isinstance(error,product.MailboxIncomplete):
                reason=str(error)
                detail=reason if reason in reasons else "mailbox incomplete"
            elif isinstance(error,OSError):
                detail="errno="+str(error.errno)
            entry={"function":name,"line":frame.f_lineno,"detail":detail}
            # If the native mbox format is still unsupported, report only
            # structural predicates and spacing, not the sender or date.
            if name=="scan_mbox_stream" and detail=="unsupported mbox format":
                line=frame.f_locals.get("line")
                if isinstance(line,bytes):
                    match=__import__("re").fullmatch(
                        rb"From [^\s]+( +)(.*)\r?\n",line)
                    entry["separator_shape"]={"from_prefix":line.startswith(b"From "),
                        "length":len(line),"newline":line.endswith(b"\n"),
                        "sender_date_spaces":len(match.group(1)) if match else None,
                        "weekday":bool(match and match.group(2)[:3] in
                            (b"Mon",b"Tue",b"Wed",b"Thu",b"Fri",b"Sat",b"Sun"))}
            for key in ("st","before"):
                value=frame.f_locals.get(key)
                if isinstance(value,os.stat_result):
                    entry["mode"]=oct(stat.S_IMODE(value.st_mode))
                    entry["uid"]=value.st_uid
                    entry["gid"]=value.st_gid
                    entry["links"]=value.st_nlink
                    break
            add(entry)
        elif event=="return" and name=="exact_test_headers" and arg is False:
            parsed=frame.f_locals.get("message")
            expected=frame.f_locals.get("expected")
            entry={"function":name,"matched":False}
            if parsed is not None:
                entry["parser_defects"]=len(parsed.defects)
                if isinstance(expected,dict):
                    entry["header_match"]={key:parsed.get_all(key)==[expected[key]]
                        for key in ("Message-ID","Subject","To","From","Auto-Submitted")
                        if key in expected}
            add(entry)
        return trace
    return trace,events


def mailbox_fixture_metadata(user,home):
    # Fresh disposable account only. No message bytes, names of other users,
    # credential paths, full config or arbitrary exception text are logged.
    rows={}
    for name,path in (("spool_alias",Path("/var/mail")),
                      ("spool_directory",Path("/var/spool/mail")),
                      ("spool_file",Path("/var/spool/mail",user)),
                      ("home",Path(home)),
                      ("maildir",Path(home,"Maildir"))):
        try:
            value=path.lstat()
            rows[name]={"mode":oct(stat.S_IMODE(value.st_mode)),
                        "uid":value.st_uid,"gid":value.st_gid,"links":value.st_nlink,
                        "type":"directory" if stat.S_ISDIR(value.st_mode) else
                               "file" if stat.S_ISREG(value.st_mode) else
                               "symlink" if stat.S_ISLNK(value.st_mode) else "other"}
            if name=="spool_file" and stat.S_ISREG(value.st_mode):
                rows[name]["bytes"]=value.st_size
        except OSError as error:
            rows[name]={"errno":error.errno}
    return rows


def observe_as_recipient(D,request,config,queue,parent):
    # The real product scanner permanently drops privileges. Isolate that
    # operation in a child inheriting the already-held fixture workflow locks.
    readfd,writefd=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(readfd)
        try:
            tracer,events=mailbox_fixture_trace(D.P)
            sys.settrace(tracer)
            try:
                report=D.local_operation("local-mailbox",request,config,queue,parent,None,None)
            finally:
                sys.settrace(None)
            if report.get("observation")!="message_observed":
                # Print only the existing fixed result fields plus safe
                # scanner event categories. Keep the original failure gate.
                detail={"observation":report.get("observation"),
                        "mailbox_kind":report.get("mailbox_kind"),
                        "mailbox_verified":report.get("mailbox_verified"),
                        "events":events}
                output="LMR365_PRIMARY_VM_LOCAL_SCANNER_DIAGNOSTIC="+json.dumps(detail,separators=(",",":"))+"\n"
                os.write(1,output.encode("ascii"))
            account=pwd.getpwuid(os.getuid())
            need(account.pw_name==request["recipient"].split("@")[0] and
                 os.getresuid()==(account.pw_uid,)*3 and os.getresgid()==(account.pw_gid,)*3 and
                 not os.getgroups(),"fixture_scanner_not_recipient")
            data=json.dumps(report,separators=(",",":")).encode("ascii")
            need(len(data)<=4096 and os.write(writefd,data)==len(data),"fixture_observation_receipt")
        except BaseException:
            os._exit(2)
        os._exit(0)
    os.close(writefd)
    try:
        with os.fdopen(readfd,"rb") as stream:
            data=stream.read(4097)
    finally:
        _,status=os.waitpid(pid,0)
    need(status==0 and 0<len(data)<=4096,"native_local_mailbox_observation_failed")
    return json.loads(data)


def verify_local_delivery(D,config,queue,parent,revision):
    # Only the boot-bound disposable fixture calls this. No production or
    # externally routable recipient; native local policy must match first.
    user="lmr365localprobe"
    try:
        pwd.getpwnam(user)
    except KeyError:
        pass
    else:
        raise RuntimeError("existing_local_fixture_account")
    host=command("/usr/sbin/postconf","-h","-x","myhostname").decode("ascii").strip()
    need(D.P.DNS.fullmatch(host),"fixture_local_hostname_unsupported")
    request={"run_id":uuid.uuid4().hex,"recipient":user+"@"+host,
             "backup_sha256":revision}
    need(not D.P.ROOT.exists() and not Path("/home",user).exists() and
         not Path("/var/spool/mail",user).exists() and
         not Path("/var/mail",user).exists(),"existing_local_fixture_state")
    need(command("/usr/sbin/postqueue","-j").strip()==b"" and
         command("/usr/sbin/postconf","-h","inet_interfaces").strip()==b"loopback-only",
         "local_fixture_queue_or_listener")
    command("/usr/sbin/useradd","-m","-U","-s","/bin/bash",user)
    account=D.P.local_account(user)
    need(account["home"]=="/home/"+user,"fixture_home_mismatch")
    # Product functions must prove the reviewed native local route; OAuth
    # identity must never be needed for this path.
    from unittest.mock import patch
    with patch.object(D.A,"installed_snapshot",side_effect=AssertionError("no OAuth for local mail")), \
         patch.object(D.C,"enforcing_pem_snapshot",side_effect=AssertionError("no PEM for local mail")):
        review=D.local_operation("local-preview",request,config,queue,parent,None,None)
        sha=review["plan_sha256"]
        need(review["status"]=="local_review_ready" and D.X.sha(sha) and
             review["recipient"]==request["recipient"] and not review["mail_sent"] and
             not review["mailbox_verified"],"native_local_review_failed")
        try:
            D.local_operation("local-submit",request,config,queue,parent,sha,"wrong")
        except ValueError:
            pass
        else:
            raise RuntimeError("local_wrong_approval_accepted")
        need(not D.P.ROOT.exists(),"local_wrong_approval_created_ledger")
        submission=D.local_operation("local-submit",request,config,queue,parent,sha,D.LOCAL_CONFIRM)
        need(submission["status"]=="local_submission_recorded" and
             submission["submission"]=="local_submission_accepted" and
             not submission["mailbox_verified"] and not submission["automatic_retry"],
             "native_local_submission_failed")
        # Poll observation only; never resubmit or flush a queue.
        deadline=time.monotonic()+45
        while True:
            trace=D.trace_local_migration(request)
            outcome=trace["outcome"]
            if outcome.get("transport")=="local_agent_accepted" and outcome.get("queue")=="not_observed":
                break
            need(time.monotonic()<deadline and outcome.get("transport") not in ("deferred","bounced"),
                 "native_local_trace_unverified")
            time.sleep(1)
        need(D.P.QID.fullmatch(outcome.get("queue_id","")) and
             outcome.get("dsn","").startswith("2.") and not trace["mailbox_verified"] and
             not trace["automatic_retry"],"native_local_trace_invalid")
        observation=observe_as_recipient(D,request,config,queue,parent)
        if observation.get("observation")!="message_observed":
            print("LMR365_PRIMARY_VM_LOCAL_STORAGE_DIAGNOSTIC="+
                  json.dumps(mailbox_fixture_metadata(user,account["home"]),separators=(",",":")),flush=True)
        need(observation["status"]=="local_mailbox_observation" and
             observation["observation"]=="message_observed" and observation["mailbox_verified"] and
             not observation["mailbox_modified"] and not observation["content_exported"] and
             not observation["mail_sent"] and not observation["automatic_retry"] and
             observation["request_sha256"]==D.P.digest(D.P.canonical(request)),
             "native_recipient_mailbox_not_verified")
        ledger=D.P.ledger_file(request).read_bytes()
        try:
            D.local_operation("local-submit",request,config,queue,parent,sha,D.LOCAL_CONFIRM)
        except FileExistsError:
            pass
        else:
            raise RuntimeError("local_duplicate_run_not_refused")
        need(D.P.ledger_file(request).read_bytes()==ledger and
             command("/usr/sbin/postqueue","-j").strip()==b"" and
             D.C.native_selinux_mode()=="enforcing","native_local_repeat_changed_state")
    # Only the freshly created disposable recipient is removed. The run
    # ledger is retained for acceptance evidence. No production mail touched.
    command("/usr/sbin/userdel","-r",user)
    print("LMR365_PRIMARY_VM_LOCAL_MAIL=product_native_recipient_observed",flush=True)
    print("LMR365_PRIMARY_VM_LOCAL_QUEUE=correlated_and_empty",flush=True)
    print("LMR365_PRIMARY_VM_LOCAL_DUPLICATE=refused_without_resubmit",flush=True)


def main():
    need(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true",
         "disposable_vm_only")
    st=MARKER.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and
         stat.S_IMODE(st.st_mode)==0o600 and MARKER.read_bytes()==BOOT.read_bytes(),
         "boot_bound_marker_required")
    need(Path("/proc/1/comm").read_text().strip()=="systemd" and
         command("/usr/bin/hostname","-s").strip()==b"rocky-selinux-ci" and
         Path("/sys/fs/selinux/enforce").read_text().strip()=="1",
         "native_enforcing_guest_required")
    need("ID=\"rocky\"" in Path("/etc/os-release").read_text().splitlines() or
         "ID=rocky" in Path("/etc/os-release").read_text().splitlines(),"rocky_required")
    spec=importlib.util.spec_from_file_location("primary_native_vm_manager",
        str(HERE/"manage-primary-mailbox-offline.py"))
    C=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(C)
    X,O=C.X,C.O
    C.A.R.E.trusted_directory(HERE)
    need(not (Path("/var/lib")/X.BASE).exists(),"unexpected_existing_recovery_tree")
    need(not Path("/etc/postfix/m365-oauth/app.json").exists(),"real_identity_present")
    need(command("/usr/sbin/postqueue","-j").strip()==b"","queue_not_empty")
    need(command("/usr/sbin/postconf","-h","inet_interfaces").strip()==b"loopback-only",
         "loopback_only_required")
    need(command("/usr/bin/systemctl","is-active","postfix.service").strip()==b"active",
         "baseline_service_required")
    os.umask(0o077)
    fds=[]
    revision=None
    completed=False
    try:
        fds.append(O.route_lock())
        fds.append(C.A.C.lock())
        command("/usr/bin/systemctl","stop","postfix.service")
        for path in (C.RECOVERY_PARENT,O.P.CONFIG,O.P.QUEUE):
            fds.append(O.P.open_directory(path,strict=path!=O.P.QUEUE))
        parent,config,queue=fds[-3:]
        prepare_fixture_labels(C,config,queue,parent)
        # Only fixed, non-secret maintenance scope parameters in a disposable
        # VM. Keep native whitespace visible to diagnose version differences.
        scope=C.X.R.command("postconf",("-c",O.P.CONFIG,"-x",*C.SCOPE.keys()))
        need(scope.returncode==0 and not scope.stderr.strip() and
             len(scope.stdout)<=4096,"native_fixture_scope_unverified")
        print("LMR365_PRIMARY_VM_SCOPE_OUTPUT="+repr(scope.stdout),flush=True)
        need(C.X.R.parameter_map(scope.stdout.decode("utf-8","strict"))==C.SCOPE,
             "native_fixture_scope_mismatch")
        policy,guard=C.native_selinux_offline(config,queue,parent)
        baseline=X.snapshot(config,0,policy)
        # Only disposable fixture output; no live customer config or secrets.
        overrides=C.X.R.command("postconf",("-c",O.P.CONFIG,"-P"))
        need(overrides.returncode==0 and not overrides.stderr.strip() and
             len(overrides.stdout)<=4096,"fixture_overrides_unverified")
        print("LMR365_PRIMARY_VM_STOCK_OVERRIDES="+repr(overrides.stdout),flush=True)
        native=C.read_native()
        def fixture_identity(mailbox):
            need(mailbox==MAIL,"unexpected_fixture_mailbox")
            return ("mailbox_matches","b"*64,"c"*64)
        fixture_state={"version":1,"fixture":"synthetic_no_cloud"}
        fixture_runtime=C.A.digest(fixture_state)
        def fixture_auth(mailbox):
            need(mailbox==MAIL,"unexpected_fixture_mailbox")
            return fixture_runtime
        def fresh():
            return X.review(config,0,MAIL,guard,fixture_auth,
                            identity_reader=fixture_identity,selinux=policy)
        revision,info,files=C.native_enforcing_plan(config,queue,parent,MAIL,fixture_auth,
                                                    identity_reader=fixture_identity)
        need((revision,info,files)==fresh() and X.snapshot(config,0,policy)==baseline and
             not (Path("/var/lib")/X.BASE).exists(),"native_diagnostic_changed_baseline")
        need(info["version"]==2 and info["native_before_sha256"]==X.digest(native),
             "native_review_mismatch")
        print("LMR365_PRIMARY_VM_REVIEW=native_policy_and_postconf",flush=True)
        # Exercise the product's explicit offline wrapper, not just the core.
        # Only tenant identity and AUTH are synthetic in this disposable guest.
        from unittest.mock import patch
        tenant="11111111-1111-1111-1111-111111111111"
        client="22222222-2222-2222-2222-222222222222"
        with patch.object(C,"enforcing_pem_runtime",return_value=fixture_auth), \
             patch.object(X.R,"identity_snapshot",side_effect=fixture_identity):
            need(C.enforcing_plan_host(config,queue,parent,MAIL,tenant,client,C.ENFORCING_PLAN)==
                 (revision,info["runtime_sha256"]),"native_offline_plan_failed")
            try:
                C.enforcing_apply_host(config,queue,parent,MAIL,tenant,client,
                                       "f"*64,C.ENFORCING_APPLY,C.A.CONFIRM)
            except X.Refused as error:
                need(str(error)=="reviewed_plan_changed","native_wrong_plan_unexpected_refusal")
            else:
                raise RuntimeError("native_wrong_plan_accepted")
            need(X.snapshot(config,0,policy)==baseline and not (Path("/var/lib")/X.BASE).exists(),
                 "native_wrong_plan_changed_baseline")
            need(C.enforcing_apply_host(config,queue,parent,MAIL,tenant,client,
                                        revision,C.ENFORCING_APPLY,C.A.CONFIRM)==revision,
                 "native_offline_apply_failed")
        need(C.enforcing_inspect_host(config,queue,parent,revision)=="after",
             "native_offline_inspect_failed")
        X.verify(config,0,info,files,"after",guard,C.read_native,selinux=policy)
        after=X.snapshot(config,0,policy)
        need(all(after[i][1]==baseline[i][1] for i in range(2)),
             "native_configuration_labels_changed")
        need(X.load_backup(parent,revision,0,policy)==(info,files),
             "native_private_recovery_not_verified")
        print("LMR365_PRIMARY_VM_APPLY=verified_native_labels",flush=True)
        print("LMR365_PRIMARY_VM_BACKUP=verified_native_private_labels",flush=True)
        # Real native startup of the exact applied candidate. Cloud identity
        # and SMTP AUTH remain synthetic; no message is submitted in this phase.
        events=[]
        with patch.object(C,"enforcing_pem_runtime",return_value=fixture_auth), \
             patch.object(C,"enforcing_pem_snapshot",return_value=fixture_state):
            need(C.enforcing_verify_host(config,queue,parent,revision,MAIL,tenant,client,C.ENFORCING_VERIFY)==
                 fixture_runtime,"native_enforcing_verify_failed")
            need(C.enforcing_start_host(config,queue,parent,revision,MAIL,tenant,client,
                    C.ENFORCING_START,C.A.CONFIRM,lambda:events.append("check"),
                    lambda:events.append("start"))==fixture_runtime and events==["check","start"],
                 "native_enforcing_start_failed")
        need(command("/usr/bin/systemctl","is-active","postfix.service").strip()==b"active" and
             command("/usr/sbin/postqueue","-j").strip()==b"" and
             Path("/sys/fs/selinux/enforce").read_text().strip()=="1" and
             X.snapshot(config,0,policy)==after,"native_running_candidate_unverified")
        print("LMR365_PRIMARY_VM_ENFORCING_START=product_native_check_and_running",flush=True)
        # Validate the product running-route proof against actual native
        # Postfix config, package-owned sendmail, labels and the v2 backup.
        # Only credential fingerprint is synthetic; no SMTP or sendmail call.
        spec_delivery=importlib.util.spec_from_file_location("primary_native_running_probe",
            str(HERE/"probe-primary-mailbox-delivery.py"))
        D=importlib.util.module_from_spec(spec_delivery)
        spec_delivery.loader.exec_module(D)
        request={"run_id":"1"*32,"sender":MAIL,"internal":"internal@example.invalid",
                 "external":"external@other.invalid","accepted_domain":"example.invalid",
                 "backup_sha256":revision,"tenant_id":tenant,"client_id":client}
        with patch.object(D.C,"enforcing_pem_snapshot",return_value=fixture_state), \
             patch.object(D.A,"installed_snapshot",side_effect=AssertionError("no legacy fallback")):
            report=D.prepare(request,config,queue,parent)
            need(report["status"]=="review_ready" and report["runtime_sha256"]==fixture_runtime and
                 not report["mail_sent"] and not report["inbox_verified"] and not report["automatic_retry"] and
                 X.sha(report["plan_sha256"]) and report==D.prepare(request,config,queue,parent),
                 "native_running_probe_review_failed")
            verify_local,native_sha=D.applied_local_guard(request,config,queue,parent)
            verify_local()
            need(native_sha==info["native_after_sha256"],"native_local_guard_failed")
        need(command("/usr/sbin/postqueue","-j").strip()==b"" and X.snapshot(config,0,policy)==after and
             X.load_backup(parent,revision,0,policy)==(info,files) and
             not Path("/var/lib/linuxmailrelay365-postfix-probes").exists(),
             "native_running_preview_changed_baseline")
        print("LMR365_PRIMARY_VM_RUNNING_PROBE=product_preview_v2_no_mail",flush=True)
        verify_local_delivery(D,config,queue,parent,revision)
        need(X.snapshot(config,0,policy)==after and X.load_backup(parent,revision,0,policy)==(info,files) and
             command("/usr/sbin/postqueue","-j").strip()==b"","native_local_probe_changed_route")
        # Fixture-only stop after a fully verified successful start. The
        # product itself never stops/restores an uncertain running candidate.
        command("/usr/bin/systemctl","stop","postfix.service")
        guard()
        need(C.enforcing_restore_host(config,queue,parent,revision,C.ENFORCING_RESTORE)==revision,
             "native_offline_restore_failed")
        need(X.snapshot(config,0,policy)==baseline and C.read_native()==native,
             "native_restore_mismatch")
        need(C.enforcing_restore_host(config,queue,parent,revision,C.ENFORCING_RESTORE)==revision,
             "native_restore_not_idempotent")
        need(C.enforcing_inspect_host(config,queue,parent,revision)=="before","native_restored_inspect_failed")
        print("LMR365_PRIMARY_VM_ENFORCING_OFFLINE=product_review_apply_inspect_restore",flush=True)
        guard()
        print("LMR365_PRIMARY_VM_RESTORE=exact_bytes_metadata_and_native",flush=True)
        spec_pipe=importlib.util.spec_from_file_location("primary_native_pipe_fixture",
            str(HERE/"rocky_vm_primary_pipe_enforcing.py"))
        pipe_fixture=importlib.util.module_from_spec(spec_pipe)
        spec_pipe.loader.exec_module(pipe_fixture)
        pipe_fixture.run(C,config,queue,policy,guard,baseline,native,files)
        completed=True
    finally:
        for fd in reversed(fds):
            os.close(fd)
        # On uncertainty never start with the candidate or perform a blind
        # rollback. The disposable VM is discarded by the outer runner.
        if completed:
            command("/usr/bin/systemctl","start","postfix.service")
            need(command("/usr/bin/systemctl","is-active","postfix.service").strip()==b"active",
                 "baseline_service_restart_failed")
            need(command("/usr/sbin/postqueue","-j").strip()==b"","queue_changed")
            need(Path("/sys/fs/selinux/enforce").read_text().strip()=="1","enforcement_changed")
            MARKER.unlink()
    print("LMR365_PRIMARY_VM_BASELINE=running_restored")
    print("LMR365_PRIMARY_VM_REAL_OAUTH_AUTH=no")
    print("LMR365_PRIMARY_VM_REAL_PIPE_DELIVERY=no")

if __name__=="__main__":
    main()
