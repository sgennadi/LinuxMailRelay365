#!/usr/bin/env python3
"""Experimental root-only managed primary TPM broker JSON command.

Invoke from a separately verified, root-owned package with python3 -I -B.
No automatic package deployment, Postfix route changes, mail submission,
cloud calls, reboot or automatic retry. Post-reboot rollback is separately
confirmed and bound to an untouched recovery cursor. A local root administrator
must independently review the source package and exclusive maintenance.
A failure after dispatch is an unknown outcome; inspect the durable journal.
"""
import json
import os
from pathlib import Path
import re
import stat
import sys

HERE = Path(__file__).absolute().parent
MAX_REQUEST = 4096
CONFIRMATIONS = {
    "review": None,
    "prepare": "PREPARE_PRIMARY_TPM_BROKER_INSTALL",
    "apply": "APPLY_PRIMARY_TPM_BROKER",
    "rollback": "ROLLBACK_PRIMARY_TPM_BROKER",
}
MAINTENANCE = "EXCLUSIVE_PRIMARY_TPM_BROKER_MAINTENANCE"
RECOVERY_PREPARE = "PREPARE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK"
RECOVERY_EXECUTE = "EXECUTE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK"
FIELDS = {"version", "nonce", "action", "maintenance", "approval",
          "maintenance_confirmation", "confirmation", "uid", "gid"}


def need(ok):
    if not ok:
        raise ValueError("broker_managed_command_unverified")


def sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result)
        result[key] = value
    return result


def request(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_REQUEST)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(type(value) is dict and (set(value) == FIELDS or
         (set(value) == FIELDS | {"expected_journal"} and value.get("action") == "rollback" and
          sha(value.get("expected_journal"))) or
         (set(value) == FIELDS | {"expected_identity"} and value.get("action") in ("prepare", "apply") and
          sha(value.get("expected_identity")))) and
         type(value["version"]) is int and value["version"] == 1 and
         sha(value["nonce"]) and type(value["action"]) is str and
         value["action"] in CONFIRMATIONS)
    action = value["action"]
    need(value["confirmation"] == CONFIRMATIONS[action])
    if action == "review":
        need(all(value[k] is None for k in ("maintenance", "approval",
             "maintenance_confirmation", "uid", "gid")))
    else:
        need(sha(value["maintenance"]) and
             value["maintenance_confirmation"] == MAINTENANCE)
        if action == "prepare":
            need(value["approval"] is None and all(
                type(value[k]) is int and 201 <= value[k] <= 999
                for k in ("uid", "gid")))
        else:
            need(sha(value["approval"]) and value["uid"] is None and value["gid"] is None)
    return value


def dispatch(value, maintenance, installer):
    # Revalidate even when called as a library by contract tests.
    value = request(json.dumps(value, ensure_ascii=True, allow_nan=False).encode("ascii"))
    action = value["action"]
    m, a = value["maintenance"], value["approval"]
    journal = None
    if action == "review":
        result = maintenance.native_review()
        need(result["kernel_exclusion_proven"] is False and
             result["operator_exclusion_required"] is True and sha(result["digest"]))
        m = result["digest"]
        state = "maintenance_reviewed"
    else:
        extra = {key:value[key] for key in ("expected_journal","expected_identity") if key in value}
        result = installer.run(action, m, value["maintenance_confirmation"],
                               value["confirmation"], approval=a,
                               uid=value["uid"], gid=value["gid"], **extra)
        need(result["production_ready"] is False)
        state = result["state"]
        if action == "prepare":
            need(state == "install_review_prepared" and result["changes_applied"] is False
                 and sha(result["approval"]))
            a = result["approval"]
        else:
            need(state == ("installed" if action == "apply" else "rolled_back") and
                 result["approval"] == a and sha(result["journal"]) and
                 result["cloud_delivery_verified"] is False and
                 result["physical_tpm_verified"] is False)
            journal = result["journal"]
    return {"version": 1, "nonce": value["nonce"], "action": action,
            "state": state, "maintenance": m, "approval": a, "journal": journal,
            "uid": value["uid"], "gid": value["gid"],
            "journal_written": action != "review",
            "system_state_verified": action in ("apply", "rollback"),
            "kernel_exclusion_proven": False, "production_ready": False,
            "cloud_delivery_verified": False, "physical_tpm_verified": False,
            "automatic_retry": False}


def trusted_package():
    # All local imports occur only after the filesystem trust check. This
    # does not authenticate the package publisher or protect against root.
    need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
         sys.dont_write_bytecode and HERE == HERE.resolve(strict=True))
    for parent in (HERE,) + tuple(HERE.parents):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
             not info.st_mode & 0o6022)
    count = 0
    for root, dirs, names in os.walk(str(HERE), followlinks=False):
        for name in dirs + names:
            count += 1
            need(count <= 512)
            item = (Path(root) / name).lstat()
            need(item.st_uid == 0 and not item.st_mode & 0o6022 and
                 (stat.S_ISDIR(item.st_mode) or
                  (stat.S_ISREG(item.st_mode) and item.st_nlink == 1)))
    need(count > 0)


def prepared_request(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_REQUEST)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(type(value) is dict and set(value) == {"version","nonce"} and
         type(value["version"]) is int and value["version"] == 1 and sha(value["nonce"]))
    return value


def recovery_prepare_request(raw, execute=False):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_REQUEST)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(type(execute) is bool)
    hashes = ("nonce","maintenance","install_approval","install_journal","target_review","proposal")
    if execute:
        hashes += ("initial_recovery_journal",)
    need(type(value) is dict and set(value) == set(hashes) |
         {"version","confirmation","maintenance_confirmation"} and
         type(value["version"]) is int and value["version"] == 1 and
         all(sha(value[k]) for k in hashes) and value["proposal"] != value["install_approval"] and
         value["confirmation"] == (RECOVERY_EXECUTE if execute else RECOVERY_PREPARE) and
         value["maintenance_confirmation"] == MAINTENANCE and
         (not execute or value["initial_recovery_journal"] != value["install_journal"]))
    return value


def main():
    try:
        mode = sys.argv[1:]
        need(mode in (["--experimental-managed-json"],["--experimental-prepared-json"],
                      ["--experimental-account-ids-json"],["--experimental-installed-json"],
                      ["--experimental-reboot-review-json"],["--experimental-recovery-prepare-json"],
                      ["--experimental-recovery-prepared-json"],["--experimental-recovery-execute-json"]))
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        value = (request(raw) if mode == ["--experimental-managed-json"] else
                 recovery_prepare_request(raw, execute=True) if mode == ["--experimental-recovery-execute-json"] else
                 recovery_prepare_request(raw) if mode == ["--experimental-recovery-prepare-json"] else
                 prepared_request(raw))
        trusted_package()
        sys.path.insert(0, str(HERE))
        import m365_tpm_broker_maintenance as M
        import m365_tpm_broker_installer as I
        if mode == ["--experimental-prepared-json"]:
            result = dict(I.inspect_prepared(), version=1, nonce=value["nonce"])
        elif mode == ["--experimental-recovery-prepare-json"]:
            result = dict(I.prepare_reboot(value["maintenance"], value["install_approval"],
                value["install_journal"], value["target_review"], value["proposal"],
                value["confirmation"], value["maintenance_confirmation"]), version=1, nonce=value["nonce"])
        elif mode == ["--experimental-recovery-execute-json"]:
            result = dict(I.execute_reboot(value["maintenance"], value["install_approval"],
                value["install_journal"], value["target_review"], value["proposal"],
                value["initial_recovery_journal"], value["confirmation"],
                value["maintenance_confirmation"]), version=1, nonce=value["nonce"])
        elif mode == ["--experimental-recovery-prepared-json"]:
            result = dict(I.inspect_recovery(), version=1, nonce=value["nonce"])
        elif mode == ["--experimental-reboot-review-json"]:
            result = dict(I.inspect_reboot(), version=1, nonce=value["nonce"])
        elif mode == ["--experimental-installed-json"]:
            result = dict(I.inspect_prepared(installed=True), version=1, nonce=value["nonce"])
        elif mode == ["--experimental-account-ids-json"]:
            result = dict(I.suggest_install_ids(), version=1, nonce=value["nonce"])
        else:
            result = dispatch(value, M, I)
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=True, allow_nan=False) + "\n")
        return 0
    except Exception:
        # No arbitrary error, configuration, path, credential or traceback.
        # Never infer that the command made no changes after an error.
        sys.stderr.write("broker_managed_command_refused_or_outcome_unknown\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
