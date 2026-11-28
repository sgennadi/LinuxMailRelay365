"""Read-only candidate switch of the existing primary Postfix pipe to Broker.

No CLI, live configuration writes, package installation, service operation,
TPM operation or SMTP. Only the exact existing primary pipe is eligible.
The future stopped-host transaction must bind this plan to verified installed
client/server artifacts, active identity, native sandbox and rollback evidence.
Linux/Python 3.6+.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re

import m365_tpm_broker_postfix_launcher as launcher

HERE = Path(__file__).resolve().parent
LIMIT = 524288
PIPE_KEY = "m365xoauth2/unix"
OLD_PIPE = (b"m365xoauth2 unix - n n - 2 pipe\n"
            b"  flags=q user=m365mailer argv=/usr/bin/python3 "
            b"/usr/local/libexec/m365_xoauth2_transport.py --recipient ${recipient}\n")
NEW_PIPE = (b"m365xoauth2 unix - n n - 2 pipe\n"
            b"  flags=q user=m365mailer argv=/usr/bin/python3 -I -B "
            b"/usr/local/libexec/lmr365-tpm-postfix/launcher.py --recipient ${recipient}\n")
OLD_TOKENS = OLD_PIPE.decode("ascii").split()
NEW_TOKENS = NEW_PIPE.decode("ascii").split()
MAPS = ("transport_maps", "sender_dependent_default_transport_maps",
        "sender_dependent_relayhost_maps", "content_filter")
REQUIRED = {"config_directory": "/etc/postfix", "queue_directory": "/var/spool/postfix",
            "multi_instance_enable": "no", "multi_instance_directories": "",
            "default_transport": "m365xoauth2:", "relay_transport": "m365xoauth2:",
            "relayhost": "", "m365xoauth2_destination_recipient_limit": "1",
            "m365xoauth2_destination_concurrency_limit": "2"}


class Refused(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise Refused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(obj):
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("ascii"))


def check_bytes(raw):
    need(type(raw) is bytes and 0 < len(raw) <= LIMIT and
         b"\0" not in raw and b"\r" not in raw,
         "broker_route_config_format")
    try:
        raw.decode("utf-8", "strict")
    except UnicodeError:
        raise Refused("broker_route_config_format") from None


def compile_candidate(main, master):
    """Return exact candidate bytes; all unrelated bytes are preserved."""
    check_bytes(main)
    check_bytes(master)
    lines = master.splitlines(keepends=True)
    headers = [i for i, line in enumerate(lines)
               if re.match(rb"^m365xoauth2(?:[ \t]|$)", line)]
    need(len(headers) == 1, "broker_route_pipe_missing_or_duplicate")
    i = headers[0]
    # Do not silently normalize whitespace or arguments in a custom pipe.
    need(b"".join(lines[i:i+2]) == OLD_PIPE, "broker_route_pipe_not_exact")
    # Reject hidden continuation options, even after blank/comment lines.
    for line in lines[i+2:]:
        stripped = line.strip()
        if not stripped or stripped.startswith(b"#"):
            continue
        need(line[:1] not in (b" ", b"\t"), "broker_route_extra_pipe_options")
        break
    result = b"".join(lines[:i]) + NEW_PIPE + b"".join(lines[i+2:])
    return main, result


def compare_native(before, after):
    """Compare independently parsed effective postconf state, not raw guesses.

    Snapshots come from the existing primary route's native_snapshot helper,
    supplemented with native effective limit settings. That helper refuses
    unknown service overrides. No native or explicit setting may change.
    """
    required = {"explicit", "expanded", "services", "limits"}
    need(type(before) is dict and type(after) is dict and
         set(before) == set(after) and set(before) in
         (required, required | {"relay_overrides"}),
         "broker_route_native_shape")
    for k in ("explicit", "expanded", "limits"):
        need(type(before[k]) is dict and before[k] == after[k],
             "broker_route_native_parameters_changed")
    combined = dict(before["expanded"], **before["limits"])
    need(all(combined.get(k) == v for k, v in REQUIRED.items()) and
         all(combined.get(k) == "" for k in MAPS),
         "broker_route_scope_unverified")
    if "relay_overrides" in before:
        need(before["relay_overrides"] == after["relay_overrides"],
             "broker_route_overrides_changed")
        allowed = {"relay/unix/syslog_name": "postfix/$service_name",
                   "relay/unix/smtp_fallback_relay": ""}
        need(type(before["relay_overrides"]) is dict and
             bool(before["relay_overrides"]) and
             all(k in allowed and v == allowed[k]
                 for k, v in before["relay_overrides"].items()),
             "broker_route_unsafe_overrides")
    old, new = before["services"], after["services"]
    need(type(old) is dict and type(new) is dict and
         old.get(PIPE_KEY) == OLD_TOKENS and new.get(PIPE_KEY) == NEW_TOKENS and
         {k:v for k,v in old.items() if k != PIPE_KEY} ==
         {k:v for k,v in new.items() if k != PIPE_KEY},
         "broker_route_native_service_changed")


def approved_plan(raw, before, after, identity_digest, client_hashes):
    """Pure plan compiler. No proof of host readiness is implied by a hash."""
    candidate = compile_candidate(*raw)
    compare_native(before, after)
    need(type(identity_digest) is str and re.fullmatch(r"[0-9a-f]{64}", identity_digest)
         and type(client_hashes) is dict and set(client_hashes) == set(launcher.MODULES)
         and all(type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v)
                 for v in client_hashes.values()), "broker_route_identity_or_client_unverified")
    evidence = {"schema": 1, "change": "primary_pipe_argv_only",
                "main_before": sha(raw[0]), "main_after": sha(candidate[0]),
                "master_before": sha(raw[1]), "master_after": sha(candidate[1]),
                "native_before": digest(before), "native_after": digest(after),
                "identity": identity_digest, "client": client_hashes,
                "apply_supported": False}
    return {"plan": digest(evidence), "evidence": evidence, "candidate": candidate}


def canonical_directory(result):
    """Canonicalize only the redundant explicit config_directory entry.

    postconf -n with -c can expose a command-selected directory in the
    explicit map. The existing native helper has already verified the
    expanded directory equals the actual queried directory and normalized
    its private staging prefix. Accept only absent or the exact normalized
    native default in the explicit map. Do not ignore any other setting.
    """
    need(type(result) is dict and type(result.get("explicit")) is dict and
         type(result.get("expanded")) is dict and
         result["expanded"].get("config_directory") == REQUIRED["config_directory"],
         "broker_route_native_directory_unverified")
    explicit = dict(result["explicit"])
    need("config_directory" not in explicit or
         explicit["config_directory"] == REQUIRED["config_directory"],
         "broker_route_explicit_directory_unverified")
    explicit["config_directory"] = REQUIRED["config_directory"]
    return dict(result, explicit=explicit)


def require_live_directory(primary):
    # Independently observe the host-selected configuration, without -c.
    # Never let an explicit command option hide a different live directory.
    value = primary.command("postconf", ("-h", "config_directory"))
    need(value.returncode == 0 and not value.stderr.strip() and
         value.stdout in (b"/etc/postfix\n", b"/etc/postfix"),
         "broker_route_live_directory_unverified")


def native_snapshot(directory, primary):
    directory = Path(directory)
    if directory == primary.ROOT:
        require_live_directory(primary)
    result = canonical_directory(primary.native_snapshot(directory))
    limits = {}
    for key in ("m365xoauth2_destination_recipient_limit",
                "m365xoauth2_destination_concurrency_limit"):
        value = primary.command("postconf", ("-c", str(directory), "-h", key))
        need(value.returncode == 0 and not value.stderr.strip() and
             len(value.stdout) <= 64, "broker_route_native_limit_unverified")
        limits[key] = value.stdout.decode("ascii", "strict").strip()
    result["limits"] = limits
    if directory == primary.ROOT:
        require_live_directory(primary)
    return result


def load_primary():
    spec = importlib.util.spec_from_file_location(
        "broker_existing_primary_preview", str(HERE / "preview-primary-mailbox-route.py"))
    primary = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(primary)
    return primary


# Diagnostic keys are fixed public Postfix parameter names, never arbitrary
# configuration values, service names, paths, or exception messages.
NATIVE_DIAGNOSTIC_KEYS = frozenset(REQUIRED) | frozenset(MAPS) | frozenset((
    "data_directory", "myhostname", "mydomain", "myorigin", "mydestination",
    "relay_domains", "virtual_alias_domains", "virtual_mailbox_domains",
    "local_transport", "virtual_transport", "alias_maps", "local_recipient_maps",
    "virtual_alias_maps", "virtual_mailbox_maps", "relay_recipient_maps",
    "inet_interfaces", "inet_protocols", "mynetworks", "smtpd_relay_restrictions",
    "smtpd_recipient_restrictions", "smtpd_sasl_auth_enable",
    "smtpd_tls_security_level", "smtp_sasl_auth_enable", "smtp_tls_security_level",
    "smtp_tls_policy_maps",
))
NATIVE_SECTIONS = ("explicit", "expanded", "services", "limits", "relay_overrides")
REVIEW_PHASES = ("initial", "alternate_baseline", "alternate_candidate", "after_cleanup")


def difference_codes(expected, actual):
    """Describe a mismatch without disclosing any configuration content."""
    if type(expected) is not dict or type(actual) is not dict:
        return ("shape",)
    if set(expected) != set(actual) or set(expected) - set(NATIVE_SECTIONS):
        return ("shape",)
    changed = []
    for section in NATIVE_SECTIONS:
        if section not in expected or expected[section] == actual[section]:
            continue
        before, after = expected[section], actual[section]
        if section in ("explicit", "expanded", "limits") and type(before) is dict and type(after) is dict:
            keys = set(before) | set(after)
            differences = {key for key in keys
                           if key not in before or key not in after or before[key] != after[key]}
            known = sorted(differences & NATIVE_DIAGNOSTIC_KEYS)
            changed.extend(section + "." + key for key in known)
            if differences - NATIVE_DIAGNOSTIC_KEYS:
                changed.append(section + ".other")
        elif section == "services" and type(before) is dict and type(after) is dict:
            if before.get(PIPE_KEY) != after.get(PIPE_KEY):
                changed.append("services.primary_pipe")
            if ({k: v for k, v in before.items() if k != PIPE_KEY} !=
                    {k: v for k, v in after.items() if k != PIPE_KEY}):
                changed.append("services.other")
        else:
            changed.append(section)
    return tuple(changed) or ("other",)


def verify_live(primary, raw, live, phase, guard):
    """Require exact config bytes around a fresh independent native sample."""
    need(phase in REVIEW_PHASES, "broker_route_review_phase")
    guard()
    observed_before = primary.config_bytes()
    if observed_before != raw:
        changed = tuple(name for i, name in enumerate(("main_cf", "master_cf"))
                        if observed_before[i] != raw[i])
        raise Refused("broker_route_live_bytes_changed:" + phase + ":" + ",".join(changed))
    observed = native_snapshot(primary.ROOT, primary)
    observed_after = primary.config_bytes()
    if observed_after != raw:
        changed = tuple(name for i, name in enumerate(("main_cf", "master_cf"))
                        if observed_after[i] != raw[i])
        raise Refused("broker_route_live_bytes_changed:" + phase + ":" + ",".join(changed))
    if observed != live:
        raise Refused("broker_route_live_native_changed:" + phase + ":" +
                      ",".join(difference_codes(live, observed)))
    guard()


def review_native(identity_digest, client_hashes, guard, primary=None):
    """Read live bytes twice and use private alternate config postconf only.

    Caller must prove stopped empty Postfix and a trusted reviewed candidate
    package. Client hashes and active identity are supplied by a future
    privileged coordinator; no claim of native service readiness is made here.
    """
    import os
    import stat
    import tempfile
    need(callable(guard), "broker_route_guard_required")
    primary = load_primary() if primary is None else primary
    guard()
    raw = primary.config_bytes()
    candidate = compile_candidate(*raw)
    live = native_snapshot(primary.ROOT, primary)
    verify_live(primary, raw, live, "initial", guard)
    primary.E.trusted_directory(Path("/run"))
    with tempfile.TemporaryDirectory(prefix="lmr365-broker-route-", dir="/run") as folder:
        path = Path(folder)
        primary.E.trusted_directory(path)
        need(stat.S_IMODE(path.stat().st_mode) == 0o700,
             "broker_route_stage_not_private")
        for i, pair in enumerate((raw, candidate)):
            for name, data in zip(("main.cf", "master.cf"), pair):
                flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                flags |= (os.O_CREAT | os.O_EXCL) if i == 0 else os.O_TRUNC
                fd = os.open(str(path / name), flags, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
            need(tuple((path / name).read_bytes() for name in ("main.cf", "master.cf")) == pair,
                 "broker_route_private_stage_write_unverified")
            observed = native_snapshot(path, primary)
            need(tuple((path / name).read_bytes() for name in ("main.cf", "master.cf")) == pair,
                 "broker_route_private_stage_changed")
            if i == 0:
                if observed != live:
                    raise Refused("broker_route_alternate_baseline_differs:" +
                                  ",".join(difference_codes(live, observed)))
                verify_live(primary, raw, live, "alternate_baseline", guard)
            else:
                after = observed
                compare_native(live, after)
                verify_live(primary, raw, live, "alternate_candidate", guard)
    verify_live(primary, raw, live, "after_cleanup", guard)
    result = approved_plan(raw, live, after, identity_digest, client_hashes)
    guard()
    return result
