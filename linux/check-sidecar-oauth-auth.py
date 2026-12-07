#!/usr/bin/env python3
"""Installed Sidecar PEM or managed persistent TPM2 AUTH observation; no mail."""
import argparse
import grp
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path("/etc/linuxmailrelay365/sidecar-identity")
ACTIVE = ROOT / "app.json"
TRANSPORT = "linuxmailrelay365-sidecar-transport.py"
CONFIRM = "CHECK_SIDECAR_MAILBOX_SMTP_AUTH_WITHOUT_MAIL"
spec = importlib.util.spec_from_file_location("sidecar_guard_support", str(HERE / "primary-mailbox-runtime.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
E = A.R.E


def snapshot(mailbox, tenant, client, certificate_sha):
    A.need(os.geteuid() == 0, "root_required")
    A.R.parse(A.R.encode({"mailbox": mailbox, "nonce": "0" * 64}))
    A.exact_guid(tenant)
    A.exact_guid(client)
    A.need(A.R.SHA.fullmatch(certificate_sha) is not None, "invalid_certificate_sha")
    for directory in (HERE, A.LIBEXEC, ROOT):
        E.trusted_directory(directory)
    account = pwd.getpwnam("m365mailer")
    group = grp.getgrnam("m365mailer")
    groups = sorted(set(os.getgrouplist("m365mailer", account.pw_gid)))
    A.need(account.pw_name == "m365mailer" and account.pw_uid > 0 and
           account.pw_gid == group.gr_gid > 0 and groups == [group.gr_gid],
           "unsupported_service_account_or_groups")
    raw, identity = E.read_identity(ACTIVE, ROOT, group.gr_gid)
    public = E.active_inventory("sidecar")
    A.need(public["identity_sha"] == E.digest(raw) and
           public["tenant"] == tenant and public["client"] == client and
           public["mailbox"] == mailbox and public["certificate_sha"] == certificate_sha,
           "selected_sidecar_identity_or_certificate_changed")
    if "signer" in identity:
        credentials = A.managed_tpm_snapshot(identity, group.gr_gid, target="sidecar")
        A.need(credentials["certificate_sha256"] == certificate_sha,
               "selected_sidecar_tpm_certificate_changed")
        A.check_service_tpm_access(account.pw_uid, group.gr_gid, groups,
                                   credentials["hardware"]["device"])
        version = 2
    else:
        A.need(set(identity) == {"tenant_id", "client_id", "mailbox", "certificate", "private_key"} and
               identity["certificate"] == str(ROOT / "app.crt") and
               identity["private_key"] == str(ROOT / "app.key"),
               "only_installed_sidecar_pem_pair_supported")
        key = E.secure_read(ROOT / "app.key", 32768, group.gr_gid)
        cert = E.secure_read(ROOT / "app.crt", E.MAX_PEM, modes=(0o640, 0o644))
        A.need(E.digest(E.der_from_pem(cert)) == certificate_sha, "certificate_changed")
        A.C.verify_pair(identity)
        credentials = {"certificate_sha256": certificate_sha, "key_sha256": E.digest(key),
                       "certificate_file_sha256": E.digest(cert)}
        version = 1
    sources = {}
    for installed_name, bundled_name in ((TRANSPORT, A.TRANSPORT), (A.SIGNER, A.SIGNER)):
        bundled = E.secure_read(HERE / bundled_name, 1048576, modes=(0o600, 0o640, 0o644, 0o755))
        installed = E.secure_read(A.LIBEXEC / installed_name, 1048576, modes=(0o644, 0o755))
        A.need(bundled == installed, "installed_runtime_version_mismatch")
        sources[installed_name] = hashlib.sha256(installed).hexdigest()
    A.reject_import_artifacts(A.LIBEXEC)
    A.need(E.active_inventory("sidecar") == public, "sidecar_identity_changed")
    if version == 2:
        A.need(A.managed_tpm_snapshot(identity, group.gr_gid, target="sidecar") == credentials,
               "sidecar_tpm_dependencies_changed")
    else:
        A.need(E.secure_read(ROOT / "app.key", 32768, group.gr_gid) == key and
               E.secure_read(ROOT / "app.crt", E.MAX_PEM, modes=(0o640, 0o644)) == cert,
               "sidecar_credentials_changed")
    return {"target": "sidecar", "version": version, "uid": account.pw_uid,
            "gid": group.gr_gid, "groups": groups,
            "tenant": tenant, "client": client, "mailbox": mailbox,
            "identity_sha256": public["identity_sha"],
            **credentials, "sources": sources,
            "python": A.system_executable("/usr/bin/python3"),
            "openssl": A.system_executable("/usr/bin/openssl")}


def run_auth(state, runner=subprocess.run):
    drop = A.service_privilege_drop(state["uid"], state["gid"], state["groups"])
    argv = ["/usr/bin/python3", "-E", "-s", "-B", str(A.LIBEXEC / TRANSPORT),
            "--smtp-auth-check", "--config", str(ACTIVE)]
    try:
        done = runner(argv, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      timeout=120, check=False, env=dict(A.ENV), cwd="/", preexec_fn=drop)
    except (OSError, subprocess.SubprocessError):
        raise A.AuthDiagnosticFailure("sidecar_smtp_auth_unavailable", "diagnostic_unavailable") from None
    A.require_auth_result(done, "sidecar_smtp_auth_not_verified")


def observe(mailbox, tenant, client, certificate_sha, confirmation,
            sample=snapshot, authenticate=run_auth, diagnostic=False):
    A.need(confirmation == CONFIRM, "explicit_sidecar_auth_confirmation_required")
    before = sample(mailbox, tenant, client, certificate_sha)
    A.need(before.get("target") == "sidecar" and
           before.get("certificate_sha256") == certificate_sha, "sidecar_snapshot_mismatch")
    reason = "none"
    try:
        authenticate(before)
    except Exception as exc:
        if not diagnostic:
            raise
        reason = A.auth_failure_reason(exc)
    A.need(sample(mailbox, tenant, client, certificate_sha) == before,
           "sidecar_runtime_changed_during_auth")
    runtime = A.digest(before)
    return (runtime, reason) if diagnostic else runtime


def main(argv=None):
    parser = argparse.ArgumentParser()
    for name in ("mailbox", "tenant-id", "client-id", "certificate-sha", "nonce", "confirm"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--diagnostic", action="store_true")
    args = parser.parse_args(argv)
    try:
        A.need(A.R.SHA.fullmatch(args.nonce) is not None, "invalid_nonce")
        A.need(args.confirm == CONFIRM and os.geteuid() == 0,
               "explicit_root_sidecar_auth_confirmation_required")
        # Coordinate with managed TPM provisioning and hardware cutover.
        # The root-owned lock in /run is operational, not an approval receipt.
        fd = A.T.lock()
        try:
            runtime = observe(args.mailbox, args.tenant_id, args.client_id,
                              args.certificate_sha, args.confirm, diagnostic=args.diagnostic)
        finally:
            os.close(fd)
        if args.diagnostic:
            runtime, reason = runtime
            print(json.dumps({"status": "auth_only_observed" if reason == "none" else "auth_only_unverified",
                              "nonce": args.nonce, "certificate_sha256": args.certificate_sha,
                              "runtime_sha256": runtime, "diagnostic": reason,
                              "mail_sent": False, "changes_applied": False, "automatic_retry": False}))
            return 0
        for name, value in (("STATUS", "auth_only_observed"), ("NONCE", args.nonce),
                            ("CERT_SHA256", args.certificate_sha), ("RUNTIME_SHA256", runtime),
                            ("SMTP_AUTH", "observed"), ("POSTFIX_CHANGED", "no"),
                            ("SERVICE_STARTED", "no"), ("MAIL_SUBMITTED", "no"),
                            ("QUEUE_MODIFIED", "no")):
            print("SIDECAR_OAUTH_" + name + "=" + value)
        return 0
    except Exception:
        # Never return keys, token, raw config, child output or exceptions.
        print("SIDECAR_OAUTH_STATUS=unverified")
        return 2


if __name__ == "__main__":
    sys.exit(main())
