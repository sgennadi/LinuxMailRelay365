"""Native client cutover and confined Postfix IPC; disposable VM only.

Apply the exact production candidate while Postfix is stopped. For the
offline IPC proof, replace ONLY its argv with the existing launcher's
--signing-check action. The actual delivery argv is NEVER started here.
Correlate the real cleanup/pipe receipt with one synthetic message, restore
the exact applied route, then exercise the candidate's own rollback.
No external token request, SMTP submission or production acceptance.
"""
import os
import re
import subprocess
from pathlib import Path
import stat
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent


def signing_receipt(F, rows, daemon, nonce):
    ids = set()
    for line in F.trusted_messages(rows, "cleanup", daemon):
        prefix, sep, message = line.partition(": message-id=")
        if sep and message == F.W.message_id(nonce) and 5 <= len(prefix) <= 80 and prefix.isalnum():
            ids.add(prefix)
    if len(ids) != 1:
        return None
    qid = next(iter(ids))
    prefix = qid + ": to=<" + F.W.RECIPIENT + ">,"
    suffix = " (delivered via m365xoauth2 service (" + F.W.SUCCESS + "))"
    matches = []
    for line in F.trusted_messages(rows, "pipe", daemon):
        if line.startswith(prefix) and line.endswith(suffix):
            fields = [item.strip() for item in line[len(prefix):-len(suffix)].split(",")]
            if (all(fields.count(item) == 1 for item in
                    ("relay=m365xoauth2", "dsn=2.0.0", "status=sent")) and
                    all(sum(field.startswith(key + "=") for field in fields) == 1
                        for key in ("relay", "dsn", "status"))):
                matches.append(line)
    return qid if len(matches) == 1 else None


def client_failure_evidence(F, pipe):
    """Only allowlisted client reason codes and native SELinux type summaries."""
    F.disposable()
    import m365_tpm_broker_postfix as client
    import m365_tpm_broker_service as service
    reasons = set()
    for line in pipe:
        for match in re.finditer(r"LMR365_BROKER_CLIENT=([a-z]+):([a-z_]+);", line):
            if match[1] in client.CLIENT_PHASES and match[2] in client.CLIENT_DIAGNOSTIC_CODES:
                reasons.add(match[1] + ":" + match[2])
    for reason in sorted(reasons):
        print("LMR365_BROKER_CUTOVER_CLIENT_REASON=" + reason, flush=True)
    print("LMR365_BROKER_CUTOVER_CLIENT_REASON_COUNT=" + str(len(reasons)), flush=True)
    avcs = set()
    domains = {service.MAIL_DOMAIN, service.SIGNER_DOMAIN}
    for argv in (("/usr/sbin/ausearch", "-m", "AVC,USER_AVC", "-ts", "recent", "--raw"),
                 ("/usr/bin/journalctl", "-b", "-k", "--no-pager", "-n", "1000")):
        try:
            result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=15, check=False)
            if len(result.stdout) > 2 * 1024 * 1024:
                continue
            raw = result.stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            continue
        for line in raw.splitlines():
            perms = re.search(r"avc:\s+denied\s+\{\s*([a-z_ ]+)\s*\}", line, re.I)
            source = re.search(r"\bscontext=[^:\s]+:[^:\s]+:([A-Za-z0-9_]+):", line)
            target = re.search(r"\btcontext=[^:\s]+:[^:\s]+:([A-Za-z0-9_]+):", line)
            cls = re.search(r"\btclass=([A-Za-z0-9_]+)\b", line)
            if perms and source and target and cls and ({source[1], target[1]} & domains):
                avcs.add(":".join((source[1], target[1], cls[1],
                                  ",".join(sorted(set(perms[1].split()))))))
    for value in sorted(avcs)[:30]:
        print("LMR365_BROKER_CUTOVER_AVC=" + value, flush=True)
    print("LMR365_BROKER_CUTOVER_AVC_DISTINCT=" + str(len(avcs)), flush=True)


def verify_client_policy(F):
    """Read the loaded native TE rules, never change the enforcing mode."""
    F.disposable()
    policy = "/sys/fs/selinux/policy"
    def rules(target, cls, perm):
        raw = F.command("/usr/bin/sesearch", "--allow", "-s", "postfix_pipe_t",
                        "-t", target, "-c", cls, "-p", perm, policy, timeout=15)
        F.need(len(raw) <= 32768, "broker_cutover_policy_output_size")
        lines = [row.strip() for row in raw.decode("ascii", "strict").splitlines() if row.strip()]
        F.need(len(lines) <= 128 and all(row.startswith("allow ") for row in lines),
               "broker_cutover_policy_output_unverified")
        return lines
    for cls, perm in (("dir", "search"), ("file", "open"), ("file", "read")):
        F.need(bool(rules("security_t", cls, perm)), "broker_cutover_enforcing_read_rule_missing")
    F.need(not rules("security_t", "security", "setenforce"),
           "broker_cutover_unexpected_enforcing_write")
    for perm in ("open", "read", "write", "ioctl"):
        F.need(not rules("tpm_device_t", "chr_file", perm),
               "broker_cutover_unexpected_postfix_tpm_allow")
    print("LMR365_BROKER_CUTOVER_POLICY=read_enforcing_no_tpm_or_setenforce", flush=True)


def run_fixture(F, P, config, queue, baseline, snapshot, stopped, broker):
    F.disposable()
    F.need(os.environ.get("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE") == "true" and
           os.environ.get("LMR365_KVM_TPM_BROKER_CUTOVER_ACCEPTANCE") == "true",
           "broker_cutover_fixture_gate")
    import m365_tpm_broker_cutover as C
    import m365_tpm_broker_route as R
    import m365_tpm_broker_postfix_files as CF
    import m365_tpm_broker_activation as A
    import m365_tpm_broker_identity as I
    import m365_tpm_broker_transaction as TX

    def maintenance():
        F.disposable()
        stopped(queue)
        F.need(Path("/sys/fs/selinux/enforce").read_bytes().strip() == b"1",
               "broker_cutover_enforcing_lost")

    maintenance()
    F.need(snapshot(config) == baseline, "broker_cutover_initial_config_changed")
    verify_client_policy(F)
    # Build the exact old primary route in this synthetic guest only.
    for key, value in (("default_transport", "m365xoauth2:"),
                       ("relay_transport", "m365xoauth2:"),
                       ("m365xoauth2_destination_recipient_limit", "1"),
                       ("m365xoauth2_destination_concurrency_limit", "2")):
        F.command("/usr/sbin/postconf", "-e", key + " = " + value)
    old_master = baseline[1][0]
    F.need(b"m365xoauth2" not in old_master, "broker_cutover_existing_pipe")
    old_master += (b"" if old_master.endswith(b"\n") else b"\n") + R.OLD_PIPE
    P.T.atomic_write(config, "master.cf", old_master, baseline[1][1], 0, True)
    F.command("/usr/sbin/restorecon", "-F", P.CONFIG + "/main.cf")
    original = snapshot(config)
    raw = tuple(item[0] for item in original)
    candidate = R.compile_candidate(*raw)
    primary = R.load_primary()
    before_identity = I.read_primary_snapshot()
    broker_approval = TX.digest(broker.plan())
    status = A.show(A.command, A.KEYS)

    def broker_ready():
        maintenance()
        F.need(broker.activation.state() and
               A.show(A.command, A.KEYS)["InvocationID"] == status["InvocationID"] and
               before_identity.matches(I.read_primary_snapshot()),
               "broker_cutover_signer_changed")
        # All installed broker stages; global install guard assumes the
        # original pre-fixture Postfix route, so do not call it here.
        for item in broker.plan()["stages"]:
            F.need(broker.probe(item["name"]) == item["after"],
                   "broker_cutover_signer_stage_changed")
        return {"identity": before_identity.approval_digest(), "broker": broker_approval}

    def metadata_guard(config_fd, journal_fd, rows):
        maintenance()
        for name, item in zip(("main.cf", "master.cf"), rows):
            actual = item[1].get("selinux")
            expected = P.policy_file_label(P.CONFIG + "/" + name)
            F.need(actual is not None and P.T.label_bytes(actual).rstrip(b"\0") ==
                   P.T.label_bytes(expected).rstrip(b"\0"), "broker_cutover_label_changed")
        named = Path(P.CONFIG).lstat()
        opened = os.fstat(config_fd)
        F.need((named.st_dev, named.st_ino) == (opened.st_dev, opened.st_ino) and
               stat.S_IMODE(os.fstat(journal_fd).st_mode) == 0o700,
               "broker_cutover_anchor_changed")

    old_artifacts = {path: path.read_bytes() for path in (F.PRODUCT, F.SIGNER)}
    def old_runtime():
        maintenance()
        F.need(before_identity.matches(I.read_primary_snapshot()) and
               all(path.read_bytes() == data for path, data in old_artifacts.items()),
               "broker_cutover_old_runtime_changed")

    hashes = {}
    with CF.F.open_trusted_directory(HERE) as fd:
        for name, source in CF.SOURCES.items():
            hashes[name] = CF.F.sha_bytes(CF.F.read_regular(fd, source, 0, 0, 0o644, CF.L.MAX_MODULE))

    def native():
        return R.native_snapshot(primary.ROOT, primary)

    def fresh():
        return R.review_native(before_identity.approval_digest(), hashes, maintenance, primary)

    def client_guard(stage, direction):
        maintenance()
        F.need(snapshot(config) == original, "broker_cutover_client_route_not_original")
        if direction == "rollback":
            old_runtime()

    with tempfile.TemporaryDirectory(prefix="lmr365-native-cutover-", dir="/run") as folder:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            journal = TX.Journal(fd)
            with journal.exclusive(), CF.open_candidate_client(HERE, hashes, uuid.uuid4().hex,
                                                               client_guard) as client:
                core = C.Cutover(config, journal, client, maintenance, metadata_guard, fresh,
                                 native, broker_ready, old_runtime)
                print("LMR365_BROKER_CUTOVER_STAGE=review", flush=True)
                approval = core.prepare()
                print("LMR365_BROKER_CUTOVER_REVIEW=verified", flush=True)
                F.need(core.apply(approval, C.APPLY)["phase"] == "installed",
                       "broker_cutover_apply_unverified")
                applied = snapshot(config)
                F.need(tuple(item[0] for item in applied) == candidate and applied[0] == original[0],
                       "broker_cutover_applied_route_changed")
                print("LMR365_BROKER_CUTOVER_APPLY=exact_client_and_master", flush=True)
                # Do not start the delivery command. Use the identical native
                # pipe user, flags, Python isolation and installed launcher,
                # changing only its fixed action to a LOCAL signing check.
                diag = R.NEW_PIPE.replace(b"--recipient ${recipient}", b"--signing-check")
                F.need(diag != R.NEW_PIPE and candidate[1].count(R.NEW_PIPE) == 1,
                       "broker_cutover_diagnostic_route_unverified")
                diagnostic_master = candidate[1].replace(R.NEW_PIPE, diag)
                maintenance()
                P.T.atomic_write(config, "master.cf", diagnostic_master, applied[1][1], 0, True)
                diagnostic = snapshot(config)
                F.need(diagnostic[1][0] == diagnostic_master and diagnostic[0] == original[0],
                       "broker_cutover_diagnostic_write_failed")
                F.command("/usr/sbin/postfix", "check")
                maintenance()
                F.need(snapshot(config) == diagnostic, "broker_cutover_diagnostic_changed")
                try:
                    F.command("/usr/bin/systemctl", "start", "postfix.service")
                    pid = F.command("/usr/bin/systemctl", "show", "postfix.service",
                                    "-pMainPID", "--value").strip()
                    F.need(pid.isdigit() and int(pid) > 1, "broker_cutover_postfix_pid")
                    proc = Path("/proc") / pid.decode("ascii")
                    F.need((proc / "exe").resolve() == Path("/usr/libexec/postfix/master") and
                           b":postfix_master_t:" in (proc / "attr/current").read_bytes() and
                           not any(os.path.lexists(str(proc / "root/dev" / name))
                                   for name in ("tpm0", "tpmrm0")), "broker_cutover_postfix_sandbox")
                    # Root reads the actual master's mount namespace. A
                    # missing/hidden selinuxfs is distinct from a domain denial.
                    F.need((proc / "root/sys/fs/selinux/enforce").read_bytes().strip() == b"1",
                           "broker_cutover_postfix_enforce_namespace_unverified")
                    print("LMR365_BROKER_CUTOVER_ENFORCE_NAMESPACE=visible_to_root", flush=True)
                    nonce = uuid.uuid4().hex
                    started = int(time.time()) - 2
                    message = ("From: " + F.W.MAILBOX + "\nTo: " + F.W.RECIPIENT +
                               "\nMessage-ID: " + F.W.message_id(nonce) +
                               "\nSubject: Disposable broker signing proof\n\nNo external delivery.\n").encode("ascii")
                    F.command("/usr/sbin/sendmail", "-i", "-f", "<>", "--", F.W.RECIPIENT,
                              data=message)
                    deadline = time.monotonic() + 120
                    rows = []
                    while time.monotonic() < deadline:
                        rows = F.journal(started)
                        if signing_receipt(F, rows, "/usr/libexec/postfix", nonce) and not F.command(
                                "/usr/sbin/postqueue", "-j").strip():
                            break
                        time.sleep(1)
                    else:
                        # Fixed counters distinguish launcher/identity/IPC/
                        # signature failure without dumping mail or JWT data.
                        pipe = list(F.trusted_messages(rows, "pipe", "/usr/libexec/postfix"))
                        print("LMR365_BROKER_CUTOVER_PIPE_ROWS=" + str(len(pipe)), flush=True)
                        for label, marker in (
                                ("launcher", "Primary TPM broker launcher unavailable"),
                                ("identity", "Primary TPM broker identity or Postfix context unavailable"),
                                ("assertion", "Primary TPM broker assertion unavailable"),
                                ("certificate", "OAuth signer does not match public certificate"),
                                ("success", F.W.SUCCESS)):
                            print("LMR365_BROKER_CUTOVER_PIPE_DIAG_" + label + "=" +
                                  str(sum(marker in line for line in pipe)), flush=True)
                        try:
                            client_failure_evidence(F, pipe)
                        except Exception:
                            print("LMR365_BROKER_CUTOVER_DIAGNOSTICS=unverified", flush=True)
                        print("LMR365_BROKER_CUTOVER_PIPE_FAILURE=receipt_unverified", flush=True)
                        raise RuntimeError("broker_cutover_native_ipc_unverified")
                    print("LMR365_BROKER_CUTOVER_IPC=confined_local_ps256", flush=True)
                    print("LMR365_BROKER_CUTOVER_QUEUE=correlated_and_empty", flush=True)
                finally:
                    F.command("/usr/bin/systemctl", "stop", "postfix.service")
                maintenance()
                F.need(snapshot(config) == diagnostic, "broker_cutover_diagnostic_changed")
                P.T.atomic_write(config, "master.cf", applied[1][0], applied[1][1], 0, True)
                F.need(snapshot(config) == applied, "broker_cutover_applied_route_not_restored")
                F.need(core.restore(approval, C.RESTORE)["phase"] == "restored" and
                       snapshot(config) == original and client.probe() == CF.absent_digest(),
                       "broker_cutover_rollback_unverified")
                print("LMR365_BROKER_CUTOVER_ROLLBACK=exact_route_and_client", flush=True)
        finally:
            os.close(fd)
    maintenance()
    for name, row in zip(("main.cf", "master.cf"), baseline):
        P.T.atomic_write(config, name, row[0], row[1], 0, True)
    F.need(snapshot(config) == baseline, "broker_cutover_outer_baseline_changed")
    print("LMR365_BROKER_CUTOVER_BASELINE=restored", flush=True)
    print("LMR365_BROKER_CUTOVER_CLOUD_TESTED=no", flush=True)
