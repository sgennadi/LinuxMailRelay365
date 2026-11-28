"""Read-only native DAC target evidence for post-reboot TPM broker rollback.

Only historical root or reviewed local m365mailer group targets are supported.
Other groups lack historical identity evidence and require a separate review.
Collect exact udev rule/config inventories, without executing rules, loading
them, triggering devices or interpreting arbitrary helper programs. The
inventory is evidence for independent operator approval, not proof that a
future udev event will assign the proposed DAC. No mutation or CLI.
"""
import grp
import os
from pathlib import Path
import pwd
import re
import stat

import m365_tpm_broker_reboot_rollback as R

B, C, T, D = R.B, R.C, R.T, R.D
need, Refused = T.need, T.Refused
RULE_DIRS = tuple(Path(p) for p in (
    "/usr/lib/udev/rules.d", "/usr/local/lib/udev/rules.d",
    "/run/udev/rules.d", "/etc/udev/rules.d"))
CONF_DIRS = tuple(Path(p) for p in (
    "/usr/lib/udev/udev.conf.d", "/usr/local/lib/udev/udev.conf.d",
    "/run/udev/udev.conf.d", "/etc/udev/udev.conf.d"))
MAIN_CONF = Path("/etc/udev/udev.conf")
MAX_FILES = 2048
MAX_FILE = 1024 * 1024
MAX_BYTES = 32 * 1024 * 1024


def file_record(fd, name, owner=0):
    """Descriptor-relative read. Only explicit /dev/null masks may be links."""
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    stamp = T.metadata(before)
    need(before.st_uid == owner, "broker_reboot_target_udev_owner")
    if stat.S_ISLNK(before.st_mode):
        need(os.readlink(name, dir_fd=fd) == "/dev/null" and
             T.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp,
             "broker_reboot_target_udev_link")
        return {"kind": "mask", "uid": before.st_uid, "gid": before.st_gid,
                "mode": stat.S_IMODE(before.st_mode), "bytes": 0}
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
         not before.st_mode & 0o6022 and 0 <= before.st_size <= MAX_FILE,
         "broker_reboot_target_udev_metadata")
    handle = os.open(name, C.files.READ_FLAGS, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        need(T.metadata(os.fstat(stream.fileno())) == stamp,
             "broker_reboot_target_udev_changed")
        raw = stream.read(MAX_FILE + 1)
        need(len(raw) == before.st_size and
             T.metadata(os.fstat(stream.fileno())) == stamp and
             T.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp,
             "broker_reboot_target_udev_changed")
    return {"kind": "regular", "uid": before.st_uid, "gid": before.st_gid,
            "mode": stat.S_IMODE(before.st_mode), "bytes": len(raw),
            "sha256": C.files.sha_bytes(raw)}


def directory_records(fd, suffix, owner=0):
    anchor = C.files.directory_id(fd, owner)
    names = sorted(n for n in os.listdir(fd) if n.endswith(suffix))
    need(len(names) <= MAX_FILES and all(re.fullmatch(
        r"[A-Za-z0-9_.-]{1,255}", n) for n in names),
        "broker_reboot_target_udev_inventory")
    result = {}
    total = 0
    for name in names:
        item = file_record(fd, name, owner)
        total += item["bytes"]
        need(total <= MAX_BYTES, "broker_reboot_target_udev_budget")
        result[name] = item
    need(C.files.directory_id(fd, owner) == anchor and
         sorted(n for n in os.listdir(fd) if n.endswith(suffix)) == names,
         "broker_reboot_target_udev_changed")
    return result


def optional_directory(path, suffix):
    try:
        with C.files.open_trusted_directory(path) as fd:
            return {"state": "present", "files": directory_records(fd, suffix)}
    except FileNotFoundError:
        # A disappearing file is not equivalent to an absent directory.
        try:
            path.lstat()
        except FileNotFoundError:
            return {"state": "absent", "files": {}}
        raise Refused("broker_reboot_target_udev_changed") from None


def udev_inventory():
    try:
        result = {}
        for path in RULE_DIRS + CONF_DIRS:
            result[str(path)] = optional_directory(
                path, ".rules" if path in RULE_DIRS else ".conf")
        with C.files.open_trusted_directory(MAIN_CONF.parent) as fd:
            result[str(MAIN_CONF)] = (file_record(fd, MAIN_CONF.name)
                if C.files.exists(fd, MAIN_CONF.name) else {"kind": "absent"})
        items = [item for key, row in result.items()
                 if key != str(MAIN_CONF) for item in row["files"].values()]
        need(len(items) <= MAX_FILES and
             sum(item["bytes"] for item in items) <= MAX_BYTES,
             "broker_reboot_target_udev_budget")
        return result
    except (OSError, UnicodeError, OverflowError):
        raise Refused("broker_reboot_target_udev_unverified") from None


def broker_rule(inventory, expected_sha):
    matches = [(str(path), inventory[str(path)]["files"][C.files.RULE])
               for path in RULE_DIRS
               if C.files.RULE in inventory[str(path)]["files"]]
    need(T.sha(expected_sha) and len(matches) == 1 and
         matches[0][0] == "/etc/udev/rules.d" and
         matches[0][1]["kind"] == "regular" and
         matches[0][1]["uid"] == matches[0][1]["gid"] == 0 and
         matches[0][1]["mode"] == 0o644 and
         matches[0][1]["sha256"] == expected_sha,
         "broker_reboot_target_broker_rule_unverified")


def group_evidence(spec, target, inventory, nss_group, nss_named, nss_users, nss_groups,
                   account_state="installed"):
    """Local/NSS evidence; exclude aliases and unsupported historical groups."""
    A = C.account
    need(target.gid in (0, spec.mail_gid) and target.gid != spec.gid,
         "broker_reboot_target_historical_group_unverified")
    name = "root" if target.gid == 0 else A.MAIL
    passwd, groups, shadow, gshadow = inventory
    need(account_state in ("installed", "group_only", "absent") and
         A.classify_local(spec, inventory) == account_state and
         name in groups and name in gshadow and
         A.numeric(groups[name][1]) == target.gid and
         groups[name][0] == "x" and gshadow[name][0] in A.LOCKED and
         gshadow[name][1] == "",
         "broker_reboot_target_group_unverified")
    members = A.members(groups[name][2])
    need(members == A.members(gshadow[name][2]) and
         nss_group == nss_named and nss_group.gr_name == name and
         nss_group.gr_gid == target.gid and tuple(sorted(nss_group.gr_mem)) == members and
         sum(A.numeric(row[1]) == target.gid for row in groups.values()) == 1 and
         [g.gr_name for g in nss_groups if g.gr_gid == target.gid] == [name],
         "broker_reboot_target_group_alias")
    local_primary = sorted((n, A.numeric(row[1])) for n, row in passwd.items()
                           if A.numeric(row[2]) == target.gid)
    nss_primary = sorted((u.pw_name, u.pw_uid) for u in nss_users
                         if u.pw_gid == target.gid)
    need(local_primary == nss_primary and
         local_primary == ([("root", 0)] if target.gid == 0
                           else [(A.MAIL, spec.mail_uid)]),
         "broker_reboot_target_group_primary_users")
    if target.gid == 0:
        need(members in ((), ("root",)), "broker_reboot_target_root_members")
        restored = members
    else:
        installed_members = tuple(sorted(spec.mail_members + (A.SIGNER,)))
        expected = installed_members if account_state == "installed" else spec.mail_members
        need(members == expected, "broker_reboot_target_mail_members")
        restored = spec.mail_members
        # Reconstruct only the verified, reviewed signer-membership change.
        # This normalization is for comparison with the original target digest.
        members = installed_members
    # No password or shadow fields are returned. The account stage separately
    # validates the complete installed signer/mail identity and NSS state.
    return {"name": name, "gid": target.gid,
            "primary_users": [list(row) for row in local_primary],
            "current_members": list(members), "restored_members": list(restored)}


def native_group(spec, target):
    A = C.account
    try:
        need(A.observe_native(spec) == "installed",
             "broker_reboot_target_account_unverified")
        name = "root" if target.gid == 0 else A.MAIL
        return group_evidence(spec, target, A.local_inventory(),
                              grp.getgrgid(target.gid), grp.getgrnam(name),
                              pwd.getpwall(), grp.getgrall())
    except (OSError, KeyError, UnicodeError, OverflowError):
        raise Refused("broker_reboot_target_group_unverified") from None


def evidence(journal, approved, current, target, exclusive, inspector=None,
             observe_device=D.observe_native, observe_group=native_group,
             observe_udev=udev_inventory):
    """Read-only evidence; callbacks are injected solely for isolated tests."""
    need(callable(exclusive) and all(callable(fn) for fn in
         (observe_device, observe_group, observe_udev)),
         "broker_reboot_target_guard_required")
    review, pp, state = R.original(journal, approved)
    account, _, spec, _ = C.decode_review(review)
    B.device_after_reboot(spec, current, current.boot)
    need(target == current._replace(gid=spec.baseline.gid, mode=spec.baseline.mode) and
         target.gid in (0, account.mail_gid), "broker_reboot_target_scope")
    D.validate_evidence(target)
    inspector = C.load_preview() if inspector is None else inspector

    def sample():
        exclusive(None, None)
        need(inspector.platform() == current.boot and observe_device() == current and
             C.identity.read_primary_snapshot().approval_digest() == review["identity"],
             "broker_reboot_target_current_state_changed")
        inspector.postfix_evidence()
        group = observe_group(account, target)
        inventory = observe_udev()
        broker_rule(inventory, review["sources"]["udev/" + C.files.RULE])
        need(observe_device() == current and inspector.platform() == current.boot,
             "broker_reboot_target_current_state_changed")
        exclusive(None, None)
        return {"group": group, "udev_inventory": T.digest(inventory)}

    first = sample()
    need(sample() == first and R.original(journal, approved) == (review, pp, state),
         "broker_reboot_target_evidence_changed")
    return target_receipt(approved, review, state, current, target, first)


def target_receipt(approved, review, state, current, target, observed):
    """Canonical target evidence shared by preparation and inverse lifecycle."""
    result = {"schema": 1, "install_approval": approved, "install_state": T.digest(state),
              "install_review": T.digest(review), "current": current._asdict(),
              "target": target._asdict(), "observed": observed,
              "udev_rule_semantics_verified": False,
              "future_device_dac_verified": False, "rollback_supported": False}
    return {"evidence": result, "digest": T.digest(result)}


def native_review(journal, approved, exclusive, inspector=None):
    """Return evidence to be independently reviewed; no approval is granted."""
    journal.check()
    need(os.geteuid() == 0 and journal.owner == 0 and callable(exclusive),
         "broker_reboot_target_root_guard_required")
    report = B.native_assess(journal, approved, exclusive, inspector)
    review, pp, state = R.original(journal, approved)
    spec, current = R.checked_observation(report, review, state, approved)
    target = current._replace(gid=spec.baseline.gid, mode=spec.baseline.mode)
    return evidence(journal, approved, current, target, exclusive, inspector)


def native_preview(journal, approved, target_approval, exclusive, inspector=None):
    """Require a separate exact target evidence digest; still preview-only."""
    journal.check()
    need(os.geteuid() == 0 and journal.owner == 0 and T.sha(target_approval) and
         callable(exclusive), "broker_reboot_target_explicit_review_required")

    def verify(current, target):
        fresh = evidence(journal, approved, current, target, exclusive, inspector)
        need(fresh["digest"] == target_approval, "broker_reboot_target_approval_changed")
        return fresh["digest"]

    result = R.native_preview(journal, approved, exclusive, verify, inspector)
    proposal = result["proposal"]
    proposal["native_target_verifier_implemented"] = True
    proposal["udev_rule_semantics_verified"] = False
    proposal["future_device_dac_verified"] = False
    return {"proposal": proposal, "digest": T.digest(proposal)}
