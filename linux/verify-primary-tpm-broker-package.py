#!/usr/bin/env python3
"""Independent verifier and explicitly gated first-stage candidate publisher.

The trusted copy of this verifier and expected manifest SHA must come from
outside the untrusted directory (for example a verified Windows build).
A digest delivered together with the archive alone is not publisher trust.
Default mode is read-only. The explicit staging mode publishes only a new\nallowlisted bundle; no target imports, service start or installation.
"""
import argparse
import base64
import binascii
from contextlib import contextmanager, ExitStack
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

ROOT = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
MANIFEST = "manifest.json"
FILES = (
    "conditional-postfix-transaction.py",
    "export-hardware-oauth-cert.py",
    "inspect-conditional-postfix-activation.py",
    "inspect-primary-tpm-broker-install.py",
    "inspect-primary-tpm-broker-status.py",
    "m365_hardware_signer.py",
    "m365_tpm_broker_account.py",
    "m365_tpm_broker_activation.py",
    "m365_tpm_broker_bootstrap.py",
    "m365_tpm_broker_coordinator.py",
    "m365_tpm_broker_cutover.py",
    "m365_tpm_broker_device.py",
    "m365_tpm_broker_files.py",
    "m365_tpm_broker_identity.py",
    "m365_tpm_broker_installer.py",
    "m365_tpm_broker_maintenance.py",
    "m365_tpm_broker_policy.py",
    "m365_tpm_broker_postfix.py",
    "m365_tpm_broker_postfix_files.py",
    "m365_tpm_broker_postfix_launcher.py",
    "m365_tpm_broker_protocol.py",
    "m365_tpm_broker_reboot.py",
    "m365_tpm_broker_reboot_rollback.py",
    "m365_tpm_broker_reboot_target.py",
    "m365_tpm_broker_recovery_executor.py",
    "m365_tpm_broker_recovery_journal.py",
    "m365_tpm_broker_recovery_native.py",
    "m365_tpm_broker_route.py",
    "m365_tpm_broker_route_transaction.py",
    "m365_tpm_broker_service.py",
    "m365_tpm_broker_systemd.py",
    "m365_tpm_broker_transaction.py",
    "m365_xoauth2_transport.py",
    "manage-primary-tpm-broker-candidate.py",
    "preview-primary-mailbox-route.py",
    "selinux/lmr365_tpm_signer.fc",
    "selinux/lmr365_tpm_signer.te",
    "stage-conditional-postfix-maps.py",
    "systemd/linuxmailrelay365-primary-tpm-broker.service",
    "udev/99-lmr365-primary-tpm-broker.rules",
    "verify-primary-tpm-broker-package.py",
)
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_MANIFEST = 32768
MAX_WIRE = 32 * 1024 * 1024
STAGE_PREFIX = '.primary-tpm-broker-stage-'
STAGE_CONFIRM = 'STAGE_EXPERIMENTAL_PRIMARY_TPM_BROKER_PACKAGE'
UPDATE_CONFIRM = 'STAGE_EXPERIMENTAL_PRIMARY_TPM_BROKER_UPDATE'
UPDATE_PREFIX = ROOT.name + '-pending-'
PREPARE_CONFIRM = 'PREPARE_PRIMARY_TPM_BROKER_INSTALL'
APPLY_CONFIRM = 'APPLY_PRIMARY_TPM_BROKER'
ROLLBACK_CONFIRM = 'ROLLBACK_PRIMARY_TPM_BROKER'
RECOVERY_PREPARE_CONFIRM = 'PREPARE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK'
RECOVERY_EXECUTE_CONFIRM = 'EXECUTE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK'
MAINTENANCE_CONFIRM = 'EXCLUSIVE_PRIMARY_TPM_BROKER_MAINTENANCE'
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def need(condition, code="candidate_package_unverified"):
    if not condition:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "candidate_manifest_duplicate")
        result[key] = value
    return result


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def directory(fd, owner, group, exact=True):
    info = os.fstat(fd)
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and
         (not exact or info.st_gid == group) and not info.st_mode & 0o6022 and
         (not exact or stat.S_IMODE(info.st_mode) == 0o755),
         "candidate_package_directory")
    return stamp(info)


def read_file(fd, name, owner, group, limit=MAX_FILE):
    handle = os.open(name, READ_FLAGS, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_gid == group and
             info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o644 and
             0 < info.st_size <= limit, "candidate_package_file")
        data = stream.read(limit + 1)
        need(len(data) == info.st_size and
             stamp(os.fstat(stream.fileno())) == stamp(info) and
             stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp(info),
             "candidate_package_file_changed")
        return data


def make_manifest(payloads):
    need(type(payloads) is dict and set(payloads) == set(FILES), "candidate_package_scope")
    need(all(type(data) is bytes and 0 < len(data) <= MAX_FILE for data in payloads.values()) and
         sum(map(len,payloads.values())) <= MAX_TOTAL, "candidate_package_size")
    return {"schema":1,"kind":"primary-tpm-broker-experimental",
            "files":{name:{"sha256":sha(payloads[name]),"bytes":len(payloads[name])}
                     for name in FILES}}


def verify(fd, expected, owner=0, group=0):
    need(type(expected) is str and re.fullmatch(r"[a-f0-9]{64}",expected),
         "candidate_package_external_digest_required")
    anchor = directory(fd,owner,group)
    raw = read_file(fd,MANIFEST,owner,group,MAX_MANIFEST)
    need(sha(raw)==expected,"candidate_package_manifest_digest")
    manifest = json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(raw==canonical(manifest),"candidate_package_manifest_noncanonical")
    dirs = sorted({name.split("/")[0] for name in FILES if "/" in name})
    top = {name for name in FILES if "/" not in name} | set(dirs) | {MANIFEST}
    need(set(os.listdir(fd))==top,"candidate_package_extra_or_missing")
    children = {}
    try:
        for name in dirs:
            child = os.open(name,DIR_FLAGS,dir_fd=fd)
            try:
                initial = directory(child,owner,group)
            except BaseException:
                os.close(child)
                raise
            children[name] = (child,initial)
            need(set(os.listdir(child))=={p.split("/")[1] for p in FILES if p.startswith(name+"/")},
                 "candidate_package_extra_or_missing")
        data = {}
        for name in FILES:
            if "/" in name:
                parent,base = name.split("/")
                data[name] = read_file(children[parent][0],base,owner,group)
            else:
                data[name] = read_file(fd,name,owner,group)
            need(sum(map(len,data.values()))<=MAX_TOTAL,"candidate_package_size")
        need(manifest==make_manifest(data),"candidate_package_payload_digest")
        for name,(child,before) in children.items():
            need(directory(child,owner,group)==before and
                 stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))==before,
                 "candidate_package_directory_changed")
        need(directory(fd,owner,group)==anchor and
             read_file(fd,MANIFEST,owner,group,MAX_MANIFEST)==raw,
             "candidate_package_directory_changed")
    finally:
        for child,_ in children.values():
            os.close(child)
    return {"schema":1,"state":"candidate_package_verified","manifest_sha256":expected,
            "files":len(FILES),"production_ready":False,"publisher_verified":False,
            "changes_applied":False}



def decoded_payload(encoded, expected):
    need(type(encoded) is str and 0 < len(encoded) <= MAX_WIRE,
         "candidate_stage_payload_size")
    raw = base64.b64decode(encoded, validate=True)
    need(0 < len(raw) <= MAX_WIRE, "candidate_stage_payload_size")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(type(value) is dict and set(value) == set(FILES),
         "candidate_package_scope")
    data = {}
    total = 0
    for name in FILES:
        encoded_file = value[name]
        need(type(encoded_file) is str and
             0 < len(encoded_file) <= ((MAX_FILE + 2) // 3) * 4,
             "candidate_stage_payload_size")
        content = base64.b64decode(encoded_file, validate=True)
        total += len(content)
        need(0 < len(content) <= MAX_FILE and total <= MAX_TOTAL,
             "candidate_stage_payload_size")
        data[name] = content
    need(type(expected) is str and re.fullmatch(r"[a-f0-9]{64}", expected) and
         sha(canonical(make_manifest(data))) == expected, "candidate_stage_digest")
    return data


def write_new(fd, name, content, owner, group):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    handle = os.open(name, flags, 0o600, dir_fd=fd)
    with os.fdopen(handle, "wb") as stream:
        os.fchown(stream.fileno(), owner, group)
        os.fchmod(stream.fileno(), 0o644)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    need(read_file(fd, name, owner, group) == content,
         "candidate_stage_write_unverified")


def publish_no_replace(fd, old, new):
    # No check-then-rename fallback: a concurrently created destination
    # must never be overwritten, including symlinks and empty directories.
    fn = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(fn is not None, "candidate_stage_noreplace_unavailable")
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                   ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(fd, os.fsencode(old), fd, os.fsencode(new), 1) != 0:
        raise OSError(ctypes.get_errno(), "candidate_stage_publish_refused")


def stage(fd, payloads, expected, owner=0, group=0, parent_check=lambda: None,
          *, previous=None):
    """Publish into a fixed child under an already trusted parent FD.

    Preserve interrupted scratch evidence; never recursively delete or
    overwrite existing directories. Only cooperating publishers are locked.
    The existing candidate is accepted only if the exact manifest matches.
    With a separately trusted previous digest, publish an inert versioned
    sibling instead. Never switch the active package or migrate journals.
    """
    manifest = canonical(make_manifest(payloads))
    need(type(expected) is str and re.fullmatch(r"[a-f0-9]{64}", expected) and
         sha(manifest) == expected, "candidate_stage_digest")
    need(previous is None or (type(previous) is str and
         re.fullmatch(r"[a-f0-9]{64}", previous) and previous != expected),
         "candidate_update_previous_digest_required")
    target = ROOT.name if previous is None else UPDATE_PREFIX + expected
    anchor = directory(fd, owner, group)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    old = None
    try:
        old_stamp = None
        if previous is not None:
            old = os.open(ROOT.name, DIR_FLAGS, dir_fd=fd)
            verify(old, previous, owner, group)
            old_stamp = stamp(os.fstat(old))
        def check():
            parent_check()
            # Publishing legitimately changes parent ctime, size and mtime.
            need(directory(fd, owner, group)[:5] == anchor[:5],
                 "candidate_stage_parent_changed")
            if old is not None:
                need(stamp(os.stat(ROOT.name, dir_fd=fd, follow_symlinks=False)) ==
                     stamp(os.fstat(old)) == old_stamp,
                     "candidate_update_active_package_changed")
                verify(old, previous, owner, group)

        def receipt(verified, published):
            if previous is None:
                return stage_receipt(verified, published)
            return update_receipt(verified, previous, published)

        check()
        need(not any(n.startswith(STAGE_PREFIX) for n in os.listdir(fd)),
             "candidate_stage_interrupted_review_required")
        try:
            existing = os.open(target, DIR_FLAGS, dir_fd=fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            try:
                verified = verify(existing, expected, owner, group)
                need(stamp(os.stat(target, dir_fd=fd, follow_symlinks=False)) ==
                     stamp(os.fstat(existing)), "candidate_stage_destination_changed")
                check()
            finally:
                os.close(existing)
            return receipt(verified, False)
        name = STAGE_PREFIX + uuid.uuid4().hex
        os.mkdir(name, 0o700, dir_fd=fd)
        os.fsync(fd)
        work = os.open(name, DIR_FLAGS, dir_fd=fd)
        children = {}
        try:
            os.fchown(work, owner, group)
            os.fchmod(work, 0o700)
            for sub in sorted({p.split("/")[0] for p in FILES if "/" in p}):
                os.mkdir(sub, 0o700, dir_fd=work)
                child = os.open(sub, DIR_FLAGS, dir_fd=work)
                children[sub] = child
                os.fchown(child, owner, group)
                os.fchmod(child, 0o755)
            for path in FILES:
                if "/" in path:
                    sub, base = path.split("/")
                    write_new(children[sub], base, payloads[path], owner, group)
                else:
                    write_new(work, path, payloads[path], owner, group)
            for child in children.values():
                os.fsync(child)
            write_new(work, MANIFEST, manifest, owner, group)
            os.fchmod(work, 0o755)
            os.fsync(work)
            verify(work, expected, owner, group)
            check()
            need(stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) ==
                 stamp(os.fstat(work)), "candidate_stage_scratch_changed")
            publish_no_replace(fd, name, target)
            os.fsync(fd)
            check()
            destination = os.open(target, DIR_FLAGS, dir_fd=fd)
            try:
                need(stamp(os.fstat(destination)) == stamp(os.fstat(work)),
                     "candidate_stage_destination_changed")
                verified = verify(destination, expected, owner, group)
                check()
                return receipt(verified, True)
            finally:
                os.close(destination)
        finally:
            for child in children.values():
                os.close(child)
            os.close(work)
    finally:
        if old is not None:
            os.close(old)
        fcntl.flock(fd, fcntl.LOCK_UN)


def stage_receipt(verified, published):
    return {"schema": 1, "state": "candidate_package_staged" if published
            else "candidate_package_already_present",
            "manifest_sha256": verified["manifest_sha256"],
            "files": verified["files"], "package_files_written": published,
            "services_changed": False, "installer_executed": False,
            "publisher_verified": False, "production_ready": False}


def update_receipt(verified, previous, published):
    return {"schema": 1, "state": "candidate_update_staged" if published
            else "candidate_update_already_present",
            "manifest_sha256": verified["manifest_sha256"],
            "previous_manifest_sha256": previous, "files": verified["files"],
            "package_files_written": published, "active_package_changed": False,
            "journals_changed": False, "services_changed": False,
            "installer_executed": False, "activation_supported": False,
            "publisher_verified": False, "production_ready": False}


@contextmanager
def staging_parent(create=True):
    need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
         sys.dont_write_bytecode, "candidate_stage_root_required")
    # Only this dedicated parent may be created. /opt must already exist,
    # be real and root-owned. Never follow links or change existing modes.
    root = os.open("/", DIR_FLAGS)
    try:
        directory(root, 0, 0, exact=False)
        opt = os.open("opt", DIR_FLAGS, dir_fd=root)
        try:
            directory(opt, 0, 0, exact=False)
            name = ROOT.parent.name
            created = False
            if create:
                try:
                    os.mkdir(name, 0o755, dir_fd=opt)
                    created = True
                except FileExistsError:
                    pass
            fd = os.open(name, DIR_FLAGS, dir_fd=opt)
            try:
                if created:
                    os.fchown(fd, 0, 0)
                    os.fchmod(fd, 0o755)
                    os.fsync(fd)
                    os.fsync(opt)
                parent = directory(fd, 0, 0)
                def check():
                    directory(opt, 0, 0, exact=False)
                    need(stamp(os.stat("opt", dir_fd=root, follow_symlinks=False))[:5] ==
                         stamp(os.fstat(opt))[:5] and
                         stamp(os.stat(name, dir_fd=opt, follow_symlinks=False))[:5] ==
                         parent[:5], "candidate_stage_parent_changed")
                check()
                yield fd, check
                check()
            finally:
                os.close(fd)
        finally:
            os.close(opt)
    finally:
        os.close(root)


# The first compatibility contract deliberately excludes changes to every
# executable transaction, runtime, unit, policy and journal reader asset.
# Equality of those assets is not a native host-readiness proof.
UPDATE_SAFE_FILES = frozenset(("verify-primary-tpm-broker-package.py",))
HISTORY_ROOT = Path("/var/lib/linuxmailrelay365-primary-tpm-broker-recovery")
HISTORY_SOURCES = {
    "runtime/bootstrap.py": "m365_tpm_broker_bootstrap.py",
    "runtime/m365_hardware_signer.py": "m365_hardware_signer.py",
    "runtime/m365_xoauth2_transport.py": "m365_xoauth2_transport.py",
    "runtime/m365_tpm_broker_protocol.py": "m365_tpm_broker_protocol.py",
    "runtime/m365_tpm_broker_identity.py": "m365_tpm_broker_identity.py",
    "runtime/m365_tpm_broker_service.py": "m365_tpm_broker_service.py",
    "systemd/linuxmailrelay365-primary-tpm-broker.service": "systemd/linuxmailrelay365-primary-tpm-broker.service",
    "policy/lmr365_tpm_signer.te": "selinux/lmr365_tpm_signer.te",
    "policy/lmr365_tpm_signer.fc": "selinux/lmr365_tpm_signer.fc",
    "udev/99-lmr365-primary-tpm-broker.rules": "udev/99-lmr365-primary-tpm-broker.rules",
}


def sha_value(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def verified_manifest(fd, expected, owner, group):
    verify(fd, expected, owner, group)
    raw = read_file(fd, MANIFEST, owner, group, MAX_MANIFEST)
    need(sha(raw) == expected, "candidate_update_manifest_changed")
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique)


def history_private(fd, name, owner, group, limit):
    """Read fixed private evidence without creating or following any files."""
    handle = os.open(name, READ_FLAGS, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and
             info.st_gid == group and stat.S_IMODE(info.st_mode) == 0o600 and
             info.st_nlink == 1 and 0 < info.st_size <= limit,
             "candidate_update_history_file")
        raw = stream.read(limit + 1)
        need(len(raw) == info.st_size and stamp(os.fstat(stream.fileno())) ==
             stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp(info),
             "candidate_update_history_changed")
        return raw


def history_json(fd, name, owner, group, limit=32768):
    raw = history_private(fd, name, owner, group, limit)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(type(value) is dict and canonical(value) == raw,
         "candidate_update_history_noncanonical")
    return value, sha(raw)


@contextmanager
def history_locked(parent, name, owner, group, *, relocation=None):
    """Existing journal and lock only, shared nonblocking flock."""
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        anchor = directory(fd, owner, group, exact=False)
        need(anchor[3:5] == (owner, group) and stat.S_IMODE(anchor[2]) == 0o700,
             "candidate_update_history_directory")
        lock = os.open("transaction.lock", READ_FLAGS, dir_fd=fd)
        try:
            info = os.fstat(lock)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and
                 info.st_gid == group and stat.S_IMODE(info.st_mode) == 0o600 and
                 info.st_nlink == 1 and info.st_size == 0,
                 "candidate_update_history_lock")
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)

            def check():
                nonlocal anchor
                current_name = name if relocation is None else relocation["name"]
                if current_name != name:
                    # A successful, explicitly authorized same-parent rename
                    # changes ctime, not the contents or identity of the directory.
                    need(not entry_exists(parent, name), "candidate_retirement_live_history_reappeared")
                    actual = stamp(os.fstat(fd))
                    need(actual[:8] == anchor[:8] and actual == relocation["stamp"],
                         "candidate_retirement_relocated_history_changed")
                    anchor = actual
                need(stamp(os.fstat(fd)) == stamp(os.stat(current_name, dir_fd=parent,
                     follow_symlinks=False)) == anchor and
                     stamp(os.fstat(lock)) == stamp(os.stat("transaction.lock",
                     dir_fd=fd, follow_symlinks=False)) == stamp(info),
                     "candidate_update_history_changed")

            check()
            yield fd, check
            check()
        finally:
            os.close(lock)
    finally:
        os.close(fd)


def history_cursor(value, review_id):
    """Only stable cursor classification and digest linkage, not native recovery approval."""
    need(set(value) == {"schema", "id", "plan", "approval", "completed",
                        "pending", "phase", "revision"} and
         type(value["schema"]) is int and value["schema"] == 1 and
         value["id"] == review_id and type(value["revision"]) is int and
         0 <= value["revision"] <= 10000 and type(value["completed"]) is int and
         0 <= value["completed"] <= len(PLAN_STAGES) and value["pending"] is None,
         "candidate_update_history_cursor")
    plan = value["plan"]
    need(type(plan) is dict and set(plan) == {"preview", "stages"} and
         sha_value(plan["preview"]) and type(plan["stages"]) is list and
         len(plan["stages"]) == len(PLAN_STAGES) and
         sha(canonical(plan)) == value["approval"],
         "candidate_update_history_plan")
    for stage, name in zip(plan["stages"], PLAN_STAGES):
        need(type(stage) is dict and set(stage) == {"name", "before", "after"} and
             stage["name"] == name and sha_value(stage["before"]) and
             sha_value(stage["after"]) and stage["before"] != stage["after"],
             "candidate_update_history_plan")
    return value


def history_snapshot(parent, manifest, owner, group, *, journal_name=None):
    """Fingerprint known historical artifacts under existing locks.

    No candidate import, system interpreter check, native stage probe,
    historical approval reuse or state migration is performed here.
    """
    name = HISTORY_ROOT.name if journal_name is None else journal_name
    need(type(name) is str and "/" not in name and name not in ("", ".", ".."),
         "candidate_update_history_name")
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return {"state": "absent", "digest": None, "source_bindings_match": None}
    with history_locked(parent, name, owner, group) as (fd, check):
        names = set(os.listdir(fd))
        base = {"transaction.lock", "review.json", "reviewed-policy.pp", "maintenance.json"}
        need(names in (base, base | {"transaction.json"},
                       base | {"transaction.json", "reboot-rollback"}),
             "candidate_update_history_artifacts")
        review, review_sha = history_json(fd, "review.json", owner, group, 2*1024*1024)
        binding, binding_sha = history_json(fd, "maintenance.json", owner, group, 4096)
        policy_sha = sha(history_private(fd, "reviewed-policy.pp", owner, group, 4*1024*1024))
        need(type(review.get("schema")) is int and review["schema"] == 1 and
             type(review.get("id")) is str and re.fullmatch(r"[0-9a-f]{32}", review["id"]) and
             type(review.get("policy")) is dict and review["policy"].get("package_sha") == policy_sha and
             set(binding) == {"schema", "maintenance", "approval", "review", "policy"} and
             type(binding["schema"]) is int and binding["schema"] == 1 and
             all(sha_value(binding[k]) for k in ("maintenance", "approval", "review", "policy")) and
             binding["review"] == review_sha and binding["policy"] == policy_sha,
             "candidate_update_history_binding")
        sources = review.get("sources")
        need(type(sources) is dict and set(sources) == set(HISTORY_SOURCES) | {"runtime/python3"} and
             all(sha_value(v) for v in sources.values()),
             "candidate_update_history_sources")
        source_match = all(sources[target] == manifest["files"][asset]["sha256"]
                           for target, asset in HISTORY_SOURCES.items())
        artifacts = {"review": review_sha, "policy": policy_sha, "maintenance": binding_sha}
        label = "prepared"
        if "transaction.json" in names:
            state, state_sha = history_json(fd, "transaction.json", owner, group)
            history_cursor(state, review["id"])
            need(state["approval"] == binding["approval"] and state["plan"]["preview"] == review_sha,
                 "candidate_update_history_binding")
            need((state["phase"], state["completed"]) in
                 (("installed", len(PLAN_STAGES)), ("rolled_back", 0)),
                 "candidate_update_history_in_progress")
            artifacts["transaction"] = state_sha
            label = state["phase"]
            if "reboot-rollback" in names:
                need(label == "installed", "candidate_update_history_recovery_parent")
                with history_locked(fd, "reboot-rollback", owner, group) as (child, check_child):
                    need(set(os.listdir(child)) == {"transaction.lock", "proposal.json", "transaction.json"},
                         "candidate_update_history_artifacts")
                    report, report_sha = history_json(child, "proposal.json", owner, group)
                    cursor, cursor_sha = history_json(child, "transaction.json", owner, group)
                    history_cursor(cursor, review["id"])
                    proposal = report.get("proposal")
                    need(set(report) == {"proposal", "digest"} and type(proposal) is dict and
                         sha(canonical(proposal)) == report["digest"] and
                         report["digest"] != state["approval"] and type(proposal.get("binding")) is dict,
                         "candidate_update_history_proposal")
                    b = proposal["binding"]
                    need(b.get("id") == review["id"] and b.get("install_approval") == state["approval"] and
                         b.get("install_review") == review_sha and b.get("install_state") == state_sha and
                         b.get("policy_package") == policy_sha and cursor["plan"] == proposal.get("plan") and
                         cursor["plan"]["preview"] == sha(canonical(b)),
                         "candidate_update_history_recovery_binding")
                    if cursor["phase"] == "rollback" and cursor["completed"] == len(PLAN_STAGES) and cursor["revision"] == 0:
                        label = "recovery_prepared"
                    elif cursor["phase"] == "rolled_back" and cursor["completed"] == 0:
                        label = "recovery_complete"
                    else:
                        raise ValueError("candidate_update_history_in_progress")
                    artifacts.update(proposal=report_sha, recovery=cursor_sha)
                    check_child()
        check()
        return {"state": label, "digest": sha(canonical(artifacts)),
                "source_bindings_match": source_match}


@contextmanager
def history_parent():
    """Existing /var/lib only; no creation and no imports of target code."""
    handles = [os.open("/", DIR_FLAGS)]
    try:
        for part in HISTORY_ROOT.parent.parts[1:]:
            directory(handles[-1], 0, 0, exact=False)
            handles.append(os.open(part, DIR_FLAGS, dir_fd=handles[-1]))
        anchor = directory(handles[-1], 0, 0, exact=False)[:5]

        def check():
            for parent, child, part in zip(handles, handles[1:], HISTORY_ROOT.parent.parts[1:]):
                need(directory(child, 0, 0, exact=False)[:5] ==
                     stamp(os.stat(part, dir_fd=parent, follow_symlinks=False))[:5],
                     "candidate_update_history_parent_changed")
            need(directory(handles[-1], 0, 0, exact=False)[:5] == anchor,
                 "candidate_update_history_parent_changed")

        check()
        yield handles[-1], check
        check()
    finally:
        for handle in reversed(handles):
            os.close(handle)


@contextmanager
def hold_update_history(parent, owner, group, *, relocation=None):
    """Hold existing journal locks across a package-only exchange.

    An absent journal cannot be locked without creating it. The operator
    must exclude all other managers, especially older clients which do
    not share the package-parent lock. Never create a journal here.
    """
    try:
        os.stat(HISTORY_ROOT.name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        def check():
            try:
                os.stat(HISTORY_ROOT.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise ValueError("candidate_update_history_appeared")
        check()
        yield check
        check()
        return
    with history_locked(parent, HISTORY_ROOT.name, owner, group,
                        relocation=relocation) as (fd, original_check):
        if "reboot-rollback" in os.listdir(fd):
            with history_locked(fd, "reboot-rollback", owner, group) as (_, child_check):
                def check():
                    original_check()
                    child_check()
                yield check
                check()
        else:
            yield original_check
            original_check()


def update_slot(previous, expected, reverse):
    need(sha_value(previous) and sha_value(expected) and previous != expected and
         type(reverse) is bool, "candidate_update_previous_digest_required")
    # After activation the original pending name is the exchange slot
    # containing the prior package. Reverse swaps the exact same pair.
    return UPDATE_PREFIX + (previous if reverse else expected)


@contextmanager
def update_pair(fd, previous, expected, history_fd, owner, group,
                parent_check, history_check, reverse, exclusive, *, relocation=None):
    target = update_slot(previous, expected, reverse)
    anchor = directory(fd, owner, group)
    fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    try:
        need(not any(n.startswith(STAGE_PREFIX) for n in os.listdir(fd)),
             "candidate_stage_interrupted_review_required")
        active = os.open(ROOT.name, DIR_FLAGS, dir_fd=fd)
        try:
            pending = os.open(target, DIR_FLAGS, dir_fd=fd)
            try:
                active_stamp, pending_stamp = stamp(os.fstat(active)), stamp(os.fstat(pending))
                need(active_stamp[:2] != pending_stamp[:2],
                     "candidate_update_package_alias")
                with hold_update_history(history_fd, owner, group, relocation=relocation) as held:
                    def check(swapped=False):
                        parent_check()
                        history_check()
                        held()
                        a, p = (pending, active) if swapped else (active, pending)
                        parent = directory(fd, owner, group)
                        need((parent[:5] == anchor[:5] if swapped else parent == anchor) and
                             stamp(os.stat(ROOT.name, dir_fd=fd, follow_symlinks=False)) ==
                             stamp(os.fstat(a)) and
                             stamp(os.stat(target, dir_fd=fd, follow_symlinks=False)) ==
                             stamp(os.fstat(p)) and
                             (stamp(os.fstat(active))[:7] == active_stamp[:7] and
                              stamp(os.fstat(pending))[:7] == pending_stamp[:7] if swapped else
                              stamp(os.fstat(active)) == active_stamp and
                              stamp(os.fstat(pending)) == pending_stamp),
                             "candidate_update_package_changed")

                    check()
                    old = verified_manifest(active, previous, owner, group)
                    new = verified_manifest(pending, expected, owner, group)
                    changed = sorted(name for name in FILES if old["files"][name] != new["files"][name])
                    history = history_snapshot(history_fd, old, owner, group)
                    compatible = (bool(changed) and set(changed) <= UPDATE_SAFE_FILES and
                                  history["source_bindings_match"] is not False)

                    def recheck(swapped=False):
                        check(swapped)
                        need(verified_manifest(active, previous, owner, group) == old and
                             verified_manifest(pending, expected, owner, group) == new and
                             history_snapshot(history_fd, old, owner, group,
                                 journal_name=None if relocation is None else relocation["name"]) == history,
                             "candidate_update_review_changed")
                        check(swapped)

                    recheck()
                    evidence = {"schema": 1, "previous_manifest_sha256": previous,
                                "manifest_sha256": expected, "changed_files": changed,
                                "history": history, "verifier_only_compatible": compatible,
                                "direction": "reverse" if reverse else "forward",
                                "exchange_slot": target}
                    yield evidence, recheck
            finally:
                os.close(pending)
        finally:
            os.close(active)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


def review_update(fd, previous, expected, history_fd, owner=0, group=0,
                  parent_check=lambda: None, history_check=lambda: None, *, reverse=False):
    """Read-only compatibility review; not an execution authorization."""
    with update_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, reverse, False) as (evidence, recheck):
        recheck()
        return {"schema": 1, "state": "candidate_update_compatibility_reviewed",
                "evidence": evidence, "review_sha256": sha(canonical(evidence)),
                "activation_supported": False, "native_host_verified": False,
                "publisher_verified": False, "changes_applied": False,
                "production_ready": False}


# Every asset in the current manifest must belong to exactly one migration
# domain. Unknown additions fail closed rather than being treated as safe.
MIGRATION_DOMAINS = {
    "verifier": UPDATE_SAFE_FILES,
    "runtime": frozenset((
        "m365_hardware_signer.py", "m365_tpm_broker_bootstrap.py",
        "m365_tpm_broker_identity.py", "m365_tpm_broker_protocol.py",
        "m365_tpm_broker_service.py", "m365_xoauth2_transport.py")),
    "host_policy": frozenset((
        "selinux/lmr365_tpm_signer.te", "selinux/lmr365_tpm_signer.fc",
        "systemd/linuxmailrelay365-primary-tpm-broker.service",
        "udev/99-lmr365-primary-tpm-broker.rules")),
    "transaction": frozenset((
        "inspect-primary-tpm-broker-install.py",
        "inspect-primary-tpm-broker-status.py",
        "m365_tpm_broker_account.py", "m365_tpm_broker_activation.py",
        "m365_tpm_broker_coordinator.py", "m365_tpm_broker_device.py",
        "m365_tpm_broker_files.py", "m365_tpm_broker_installer.py",
        "m365_tpm_broker_maintenance.py", "m365_tpm_broker_policy.py",
        "m365_tpm_broker_reboot.py", "m365_tpm_broker_reboot_rollback.py",
        "m365_tpm_broker_reboot_target.py", "m365_tpm_broker_recovery_executor.py",
        "m365_tpm_broker_recovery_journal.py", "m365_tpm_broker_recovery_native.py",
        "m365_tpm_broker_systemd.py", "m365_tpm_broker_transaction.py",
        "manage-primary-tpm-broker-candidate.py")),
    "postfix_route": frozenset((
        "conditional-postfix-transaction.py", "inspect-conditional-postfix-activation.py",
        "m365_tpm_broker_cutover.py", "m365_tpm_broker_postfix.py",
        "m365_tpm_broker_postfix_files.py", "m365_tpm_broker_postfix_launcher.py",
        "m365_tpm_broker_route.py", "m365_tpm_broker_route_transaction.py",
        "preview-primary-mailbox-route.py", "stage-conditional-postfix-maps.py")),
    "certificate_export": frozenset(("export-hardware-oauth-cert.py",)),
}


def migration_domains(changed):
    names = [name for members in MIGRATION_DOMAINS.values() for name in members]
    need(len(names) == len(set(names)) and set(names) == set(FILES),
         "candidate_migration_unclassified_manifest")
    need(type(changed) is list and changed == sorted(set(changed)) and
         set(changed) <= set(FILES), "candidate_migration_changed_files")
    return {domain: sorted(set(changed) & members)
            for domain, members in sorted(MIGRATION_DOMAINS.items())
            if set(changed) & members}


@contextmanager
def migration_pair(fd, previous, expected, history_fd, owner, group,
                   parent_check, history_check, exclusive, *,
                   reverse_origin_sha=None, relocation=None):
    """Bind reverse retirement to both retained original journal trees.

    In reverse mode previous is the currently active newer package and
    expected is the historical target package in the newer digest slot.
    """
    reverse = reverse_origin_sha is not None
    need(not reverse or sha_value(reverse_origin_sha),
         "candidate_reverse_migration_origin_required")
    with update_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, reverse, exclusive,
                     relocation=relocation) as (current, pair_check):
        if not reverse:
            yield current, pair_check
            return
        need(current["history"]["state"] != "absent" and
             current["history"]["source_bindings_match"] is True and
             bool(set(migration_domains(current["changed_files"])) - {"verifier"}),
             "candidate_reverse_migration_live_history_or_scope")
        retained = retired_name(expected, reverse_origin_sha)
        archive = archive_name(expected, reverse_origin_sha)
        with hold_retained_history(history_fd, retained, owner, group) as rc, \
             hold_retained_history(history_fd, archive, owner, group) as ac:
            old = os.open(current["exchange_slot"], DIR_FLAGS, dir_fd=fd)
            try:
                manifest = verified_manifest(old, expected, owner, group)
                origin = history_snapshot(history_fd, manifest, owner, group,
                                          journal_name=retained)
                need(origin["digest"] == reverse_origin_sha and
                     origin["state"] in ("rolled_back", "recovery_complete") and
                     origin["source_bindings_match"] is True and
                     stamp(os.stat(retained, dir_fd=history_fd, follow_symlinks=False))[:2] !=
                     stamp(os.stat(archive, dir_fd=history_fd, follow_symlinks=False))[:2],
                     "candidate_reverse_migration_origin_changed")
                completed = origin["state"] == "recovery_complete"
                source = archive_read_files(history_fd, retained, owner, group, completed)
                old_review = json.loads(source["review.json"].decode("ascii"), object_pairs_hook=unique)
                old_binding = json.loads(source["maintenance.json"].decode("ascii"), object_pairs_hook=unique)
                with history_locked(history_fd, HISTORY_ROOT.name, owner, group) as (live, lc):
                    new_review, _ = history_json(live, "review.json", owner, group, 2*1024*1024)
                    new_binding, _ = history_json(live, "maintenance.json", owner, group, 4096)
                    lc()
                need(sha_value(old_review.get("identity")) and
                     new_review.get("identity") == old_review["identity"] and
                     new_review["id"] != old_review["id"] and
                     new_binding["approval"] != old_binding["approval"],
                     "candidate_reverse_migration_identity_or_approval")

                def recheck():
                    pair_check()
                    rc()
                    ac()
                    need(verified_manifest(old, expected, owner, group) == manifest and
                         history_snapshot(history_fd, manifest, owner, group, journal_name=retained) == origin and
                         history_snapshot(history_fd, manifest, owner, group, journal_name=archive) == origin and
                         archive_read_files(history_fd, retained, owner, group, completed) == source and
                         archive_read_files(history_fd, archive, owner, group, completed) == source,
                         "candidate_reverse_migration_origin_changed")
                need(not any(n.startswith(ARCHIVE_SCRATCH) for n in os.listdir(history_fd)),
                     "candidate_archive_interrupted_review_required")
                evidence = dict(current, reverse_origin={"history": origin, "archive": archive,
                    "retired_history": retained, "identity": old_review["identity"]})
                recheck()
                yield evidence, recheck
                recheck()
            finally:
                os.close(old)


def migration_plan(evidence):
    """Describe a cold migration, not permission to run or migrate code.

    Preserve the old package until its own rollback finishes. In particular,
    never let a new coordinator interpret an old transaction as permission to
    mutate. Retiring a terminal journal must be a separately reviewed,
    durable archival operation; deletion or rewriting is never an option.
    """
    groups = migration_domains(evidence["changed_files"])
    history = evidence["history"]
    state = history["state"]
    need(state in ("absent", "prepared", "installed", "rolled_back",
                   "recovery_prepared", "recovery_complete"),
         "candidate_migration_unknown_history")
    reverse = evidence["direction"] == "reverse" and type(evidence.get("reverse_origin")) is dict
    need(evidence["direction"] == "forward" or reverse, "candidate_migration_forward_only")
    steps = []
    if history["source_bindings_match"] is False:
        path = "resolve_historical_package_mismatch"
        steps = ["recover_exact_historical_package", "reinspect_without_mutation"]
    elif set(groups) <= {"verifier"}:
        path = "use_verifier_only_update"
        steps = ["use_existing_direction_bound_review"]
    else:
        path = "cold_migration_required"
        steps = ["retain_old_package_and_identity", "verify_exclusive_maintenance",
                 "verify_postfix_route_restored_and_empty"]
        if state == "prepared":
            path = "resolve_prepared_install"
            steps += ["resolve_prepared_install_using_old_package", "reinspect_history"]
        elif state == "recovery_prepared":
            path = "finish_old_recovery"
            steps += ["complete_or_resolve_recovery_using_old_package", "reinspect_history"]
        else:
            if state == "installed":
                steps += ["review_old_install_and_current_boot",
                          "rollback_using_old_package"]
            steps += ["independently_verify_broker_absence_and_native_baseline"]
            if state != "absent":
                steps += ["archive_original_and_child_journals_without_rewriting"]
            steps += ["activate_new_package_with_separate_approval",
                      "prepare_fresh_install_review_and_identity_check",
                      "approve_and_install_new_broker",
                      "verify_selinux_tpm_systemd_and_postfix",
                      "verify_reboot_and_mail_delivery_before_cutover"]
    if reverse:
        steps = [step.replace("using_old_package", "using_active_package")
                     .replace("review_old_install", "review_active_install")
                     .replace("activate_new_package_with_separate_approval", "restore_original_package_with_separate_approval")
                     .replace("approve_and_install_new_broker", "approve_and_reinstall_original_broker")
                 for step in steps]
    result = {"schema": 1, "path": path, "previous_manifest_sha256": evidence["previous_manifest_sha256"],
            "manifest_sha256": evidence["manifest_sha256"], "history": history,
            "compatibility_review_sha256": sha(canonical(evidence)),
            "changed_domains": groups, "required_steps": steps,
            "old_package_retention_required": True, "identity_retention_required": True,
            "in_place_upgrade_supported": False, "journal_migration_supported": False,
            "archive_supported": False,
            "archive_copy_supported": path == "cold_migration_required" and
                state in ("rolled_back", "recovery_complete") and history["source_bindings_match"] is True,
            "activation_supported": False,
            "native_baseline_verified": False, "production_ready": False}
    if reverse:
        result.update(direction="reverse", reverse_origin=evidence["reverse_origin"])
    return result


def review_migration(fd, previous, expected, history_fd, owner=0, group=0,
                     parent_check=lambda: None, history_check=lambda: None, *, reverse_origin_sha=None):
    with migration_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, False, reverse_origin_sha=reverse_origin_sha) as (evidence, recheck):
        plan = migration_plan(evidence)
        recheck()
        return {"schema": 1, "state": "candidate_runtime_migration_reviewed",
                "plan": plan, "plan_sha256": sha(canonical(plan)),
                "changes_applied": False, "automatic_retry": False,
                "production_ready": False}


ARCHIVE_PREFIX = HISTORY_ROOT.name + "-archive-"
ARCHIVE_SCRATCH = "." + HISTORY_ROOT.name + "-archive-work-"
ARCHIVE_CONFIRM = "COPY_TERMINAL_PRIMARY_TPM_BROKER_HISTORY"
ARCHIVE_ROOT_FILES = {"review.json": 2*1024*1024, "reviewed-policy.pp": 4*1024*1024,
                      "maintenance.json": 4096, "transaction.json": 32768}
ARCHIVE_CHILD_FILES = {"proposal.json": 32768, "transaction.json": 32768}


def archive_name(previous, history):
    need(sha_value(previous) and sha_value(history), "candidate_archive_digest")
    return ARCHIVE_PREFIX + previous + "-" + history


def archive_read_files(parent, name, owner, group, completed_recovery):
    """Copy only the fixed historical artifacts under existing shared locks."""
    with history_locked(parent, name, owner, group) as (fd, check):
        expected = set(ARCHIVE_ROOT_FILES) | {"transaction.lock"}
        if completed_recovery:
            expected.add("reboot-rollback")
        need(set(os.listdir(fd)) == expected, "candidate_archive_scope")
        result = {key: history_private(fd, key, owner, group, limit)
                  for key, limit in ARCHIVE_ROOT_FILES.items()}
        result["transaction.lock"] = b""
        if completed_recovery:
            with history_locked(fd, "reboot-rollback", owner, group) as (child, check_child):
                need(set(os.listdir(child)) == set(ARCHIVE_CHILD_FILES) | {"transaction.lock"},
                     "candidate_archive_scope")
                for key, limit in ARCHIVE_CHILD_FILES.items():
                    result["reboot-rollback/"+key] = history_private(child, key, owner, group, limit)
                result["reboot-rollback/transaction.lock"] = b""
                check_child()
        check()
        return result


def archive_write_file(fd, name, content, owner, group):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    handle = os.open(name, flags, 0o600, dir_fd=fd)
    with os.fdopen(handle, "wb") as stream:
        os.fchown(stream.fileno(), owner, group)
        os.fchmod(stream.fileno(), 0o600)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    if content:
        need(history_private(fd, name, owner, group, len(content)) == content,
             "candidate_archive_write_unverified")
    else:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        need(name == "transaction.lock" and stat.S_ISREG(info.st_mode) and
             info.st_uid == owner and info.st_gid == group and
             stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size == 0,
             "candidate_archive_lock_unverified")


def archive_terminal_history(fd, previous, expected, history_fd, approved, confirmation,
                             owner=0, group=0, parent_check=lambda: None,
                             history_check=lambda: None, *, reverse_origin_sha=None):
    """Durable private archive copy; never retire the live history or switch packages.

    This is preservation of evidence, not native rollback/baseline proof.
    Keep every source record unchanged. A separately reviewed retirement
    operation will still be required before a fresh installation.
    """
    need(sha_value(approved) and confirmation == ARCHIVE_CONFIRM,
         "candidate_archive_confirmation")
    with migration_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, True, reverse_origin_sha=reverse_origin_sha) as (evidence, recheck):
        plan = migration_plan(evidence)
        need(sha(canonical(plan)) == approved, "candidate_archive_plan_changed")
        history = plan["history"]
        need(plan["archive_copy_supported"] is True and history["state"] in
             ("rolled_back", "recovery_complete") and sha_value(history["digest"]),
             "candidate_archive_terminal_history_required")
        base = directory(history_fd, owner, group, exact=False)[:5]
        need(base[3:5] == (owner, group), "candidate_archive_parent_owner")
        target = archive_name(previous, history["digest"])
        completed = history["state"] == "recovery_complete"
        active = os.open(ROOT.name, DIR_FLAGS, dir_fd=fd)
        try:
            manifest = verified_manifest(active, previous, owner, group)
            def check():
                recheck()
                need(directory(history_fd, owner, group, exact=False)[:5] == base and
                     verified_manifest(active, previous, owner, group) == manifest,
                     "candidate_archive_parent_changed")
            check()
            need(not any(name.startswith(ARCHIVE_SCRATCH) for name in os.listdir(history_fd)),
                 "candidate_archive_interrupted_review_required")
            source = archive_read_files(history_fd, HISTORY_ROOT.name, owner, group, completed)
            check()

            def verify_copy(name):
                need(history_snapshot(history_fd, manifest, owner, group,
                                      journal_name=name) == history and
                     archive_read_files(history_fd, name, owner, group, completed) == source,
                     "candidate_archive_copy_changed")

            try:
                os.stat(target, dir_fd=history_fd, follow_symlinks=False)
            except FileNotFoundError:
                scratch = ARCHIVE_SCRATCH + uuid.uuid4().hex
                os.mkdir(scratch, 0o700, dir_fd=history_fd)
                os.fsync(history_fd)
                work = os.open(scratch, DIR_FLAGS, dir_fd=history_fd)
                child = None
                try:
                    os.fchown(work, owner, group)
                    os.fchmod(work, 0o700)
                    if completed:
                        os.mkdir("reboot-rollback", 0o700, dir_fd=work)
                        child = os.open("reboot-rollback", DIR_FLAGS, dir_fd=work)
                        os.fchown(child, owner, group)
                        os.fchmod(child, 0o700)
                    for name, raw in sorted(source.items()):
                        if "/" in name:
                            archive_write_file(child, name.split("/")[1], raw, owner, group)
                        else:
                            archive_write_file(work, name, raw, owner, group)
                    if child is not None:
                        os.fsync(child)
                    os.fsync(work)
                    verify_copy(scratch)
                    check()
                    need(archive_read_files(history_fd, HISTORY_ROOT.name, owner, group,
                                            completed) == source and
                         stamp(os.stat(scratch, dir_fd=history_fd, follow_symlinks=False)) ==
                         stamp(os.fstat(work)), "candidate_archive_source_changed")
                    publish_no_replace(history_fd, scratch, target)
                    os.fsync(history_fd)
                    verify_copy(target)
                    need(stamp(os.stat(target, dir_fd=history_fd, follow_symlinks=False)) ==
                         stamp(os.fstat(work)), "candidate_archive_destination_changed")
                finally:
                    if child is not None:
                        os.close(child)
                    os.close(work)
                written = True
            else:
                verify_copy(target)
                written = False
            check()
            need(archive_read_files(history_fd, HISTORY_ROOT.name, owner, group, completed) == source,
                 "candidate_archive_source_changed")
            verify_copy(target)
            check()
            return {"schema": 1, "state": "candidate_history_archived" if written
                    else "candidate_history_archive_already_present",
                    "previous_manifest_sha256": previous, "manifest_sha256": expected,
                    "plan_sha256": approved, "history": history, "archive": target,
                    "archive_files_written": written, "source_history_unchanged": True,
                    "source_history_retired": False, "active_package_changed": False,
                    "services_changed": False, "native_baseline_verified": False,
                    "automatic_retry": False, "production_ready": False}
        finally:
            os.close(active)


# Fixed read-only adapter run with the independently pinned HISTORICAL
# package. Do not run the pending package against an old journal. No code,
# paths, or operation names are accepted from a remote receipt or journal.
RESTORED_PROBE = r"""
import json
import os
from pathlib import Path
import re
import sys

assert os.geteuid() == os.getegid() == 0 and sys.flags.isolated and sys.dont_write_bytecode
def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("broker_retirement_duplicate_request")
        result[key] = value
    return result

raw = sys.stdin.buffer.read(4097)
request = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
assert len(raw) <= 4096 and type(request) is dict
assert set(request) in ({"nonce", "history_state"}, {"nonce", "history_state", "retired_name"},
                        {"nonce", "history_state", "retired_name", "package_slot"})
root = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
if "package_slot" in request:
    slot = request["package_slot"]
    assert type(slot) is str and re.fullmatch(re.escape(root.name) + r"-pending-[a-f0-9]{64}", slot)
    root = root.parent / slot
sys.path.insert(0, str(root))
import m365_tpm_broker_installer as I
import m365_tpm_broker_recovery_native as N
C, J, T = N.C, N.J, N.T
need = T.need
need(C.HERE == root and raw == T.canonical(request) and T.sha(request["nonce"]) and
     request["history_state"] in ("rolled_back", "recovery_complete"),
     "broker_retirement_request")
journal_name = request.get("retired_name", I.ROOT.name)
if "retired_name" in request:
    need(type(journal_name) is str and re.fullmatch(re.escape(I.ROOT.name) +
         r"-retired-[a-f0-9]{64}-[a-f0-9]{64}", journal_name) and
         not os.path.lexists(str(I.ROOT)), "broker_retirement_retained_scope")
completed_recovery = request["history_state"] == "recovery_complete"
inspector = C.load_preview()
primary = N.Route.load_primary()
boot = inspector.platform()

def forbidden(*args, **kwargs):
    raise T.Refused("broker_retirement_read_only")

with C.files.open_trusted_directory(I.ROOT.parent) as parent:
    fd = os.open(journal_name, C.files.DIR_FLAGS, dir_fd=parent)
    try:
        anchor = C.files.directory_id(fd, 0, 0, 0o700)
        def check_path():
            info = os.stat(journal_name, dir_fd=parent, follow_symlinks=False)
            need(journal_name == I.ROOT.name or not os.path.lexists(str(I.ROOT)),
                 "broker_retirement_live_history_reappeared")
            need(C.files.directory_id(fd, 0, 0, 0o700) == anchor and
                 (info.st_dev, info.st_ino) == anchor[:2],
                 "broker_retirement_journal_changed")

        with I.read_prepared(fd, check_path, installed=True, recovery=completed_recovery) as original:
            review, pp = C.read_review(original)
            account, policy, device, activation = C.decode_review(review)
            state = original.read()
            approved = state["approval"]
            binding_raw = C.files.read_regular(fd, I.BINDING, 0, 0, 0o600, I.MAX_BINDING)
            binding = json.loads(binding_raw.decode("ascii"), object_pairs_hook=T.unique)
            need(binding_raw == I.binding_bytes(original, binding["maintenance"], approved) and
                 state["id"] == review["id"] and state["plan"]["preview"] == T.digest(review),
                 "broker_retirement_history_binding")
            def guard(stage=None, direction=None):
                need((stage, direction) == (None, None), "broker_retirement_read_only")
                original.check()
                I.verify_binding(original, binding_raw)
                need(original.read() == state and C.read_review(original) == (review, pp) and
                     inspector.platform() == boot and
                     C.identity.read_primary_snapshot().approval_digest() == review["identity"],
                     "broker_retirement_history_or_identity_changed")
                N.verify_route_free(inspector, primary)
                C.account.ensure_idle(account)
                inspector.absent_install()

            def sample():
                guard()
                maintenance = I.M.native_review(inspector, primary)
                need(maintenance["digest"] == T.digest(maintenance["evidence"]) and
                     maintenance["kernel_exclusion_proven"] is False and
                     maintenance["operator_exclusion_required"] is True,
                     "broker_retirement_maintenance_unverified")
                return {"maintenance": maintenance["digest"], "boot": boot,
                        "identity": review["identity"], "device": T.digest(N.D.observe_native()._asdict()),
                        "udev": T.digest(N.V.udev_inventory())}

            guard()
            baseline = sample()
            recovery_sha = None
            if not completed_recovery:
                need(state["phase"] == "rolled_back" and state["completed"] == 0 and
                     state["pending"] is None and boot == review["boot"],
                     "broker_retirement_same_boot_required")
                with C.native_coordinator(review, pp, guard, inspector) as coordinator:
                    need(coordinator.plan() == state["plan"], "broker_retirement_plan_changed")
                    T.check_completed(state, guard, coordinator.probe)
                    need(coordinator.plan() == state["plan"], "broker_retirement_plan_changed")
            else:
                with I.read_recovery_child(original) as child:
                    saved_raw = C.files.read_regular(child.fd, J.PROPOSAL, 0, 0, 0o600, J.MAX_PROPOSAL)
                    saved = json.loads(saved_raw.decode("ascii"), object_pairs_hook=T.unique)
                    need(saved_raw == T.canonical(saved), "broker_retirement_proposal_noncanonical")
                    proposal = J.validate(saved, original, approved, saved["digest"], boot)
                    cursor = child.read()
                    need(cursor["phase"] == "rolled_back" and cursor["completed"] == 0 and
                         cursor["pending"] is None and cursor["id"] == review["id"] and
                         cursor["plan"] == proposal["plan"], "broker_retirement_recovery_incomplete")
                    target = N.D.Evidence(**proposal["binding"]["target_device"])
                    spec = N.D.Spec(target, device.signer_uid, device.signer_gid)
                    payloads = C.files.reviewed_payloads(C.HERE, review["sources"])
                    def recovery_guard(stage=None, direction=None):
                        guard(stage, direction)
                        child.check()
                        need(child.read() == cursor and C.files.read_regular(
                             child.fd, J.PROPOSAL, 0, 0, 0o600, J.MAX_PROPOSAL) == saved_raw,
                             "broker_retirement_recovery_changed")
                    with C.files.open_candidate_files(C.HERE, review["sources"], review["id"], forbidden) as files:
                        backend = N.NativeBackend(original, approved, saved["digest"], saved,
                            inspector, primary, recovery_guard, files,
                            C.account.AccountStage(account, forbidden),
                            C.policy.PolicyStage(policy, pp, forbidden),
                            N.D.DeviceStage(spec, forbidden),
                            N.A.ActivationStage(activation, forbidden),
                            payloads["udev_rule"][C.files.RULE], udev=forbidden, systemctl=forbidden)
                        def verify_guard():
                            recovery_guard()
                            backend.guard(proposal, cursor, None, None)
                        T.check_completed(cursor, verify_guard, backend.probe)
                        verify_guard()
                    recovery_guard()
                    recovery_sha = T.digest(cursor)
            need(sample() == baseline, "broker_retirement_baseline_changed")
            guard()
            result = {"schema": 1, "nonce": request["nonce"], "state": "restored_baseline_observed",
                      "history_state": request["history_state"], "original_journal": T.digest(state),
                      "recovery_journal": recovery_sha, "baseline": baseline,
                      "stages": list(T.STAGES), "changes_applied": False}
            sys.stdout.buffer.write(T.canonical(result))
    finally:
        os.close(fd)
"""


def invoke_restored_probe(active, previous, nonce, label, runner=subprocess.run, *, journal_name=None,
                          package_slot=None):
    """Execute fixed diagnostic against the verified active historical package."""
    need(sha_value(nonce) and label in ("rolled_back", "recovery_complete"),
         "candidate_retirement_probe_scope")
    verified = verify(active, previous)
    anchor = stamp(os.fstat(active))
    if package_slot is not None:
        need(journal_name is not None and type(package_slot) is str and re.fullmatch(
             re.escape(UPDATE_PREFIX) + r"[a-f0-9]{64}", package_slot),
             "candidate_retirement_probe_package_scope")
    root = ROOT if package_slot is None else ROOT.parent / package_slot
    def check():
        need(stamp(os.stat(str(root), follow_symlinks=False)) == stamp(os.fstat(active)) == anchor,
             "candidate_retirement_package_changed")
    check()
    request = {"nonce": nonce, "history_state": label}
    if journal_name is not None:
        need(type(journal_name) is str and re.fullmatch(
             re.escape(RETIRED_PREFIX + previous + "-") + r"[a-f0-9]{64}", journal_name),
             "candidate_retirement_probe_retained_scope")
        request["retired_name"] = journal_name
    if package_slot is not None:
        request["package_slot"] = package_slot
    response = runner(["/usr/bin/python3", "-I", "-B", "-c", RESTORED_PROBE],
                      input=canonical(request),
                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                      timeout=300, check=True, cwd="/",
                      env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    check()
    need(verify(active, previous) == verified, "candidate_retirement_package_changed")
    check()
    raw = response.stdout
    need(type(raw) is bytes and 0 < len(raw) <= 8192, "candidate_retirement_probe_size")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(raw == canonical(value), "candidate_retirement_probe_noncanonical")
    return value


def review_restored_baseline(fd, previous, expected, history_fd, nonce, approved,
                             owner=0, group=0, parent_check=lambda: None,
                             history_check=lambda: None, probe=invoke_restored_probe, *, reverse_origin_sha=None):
    """Read-only prerequisite for retirement; no journal is moved or edited."""
    need(sha_value(nonce) and sha_value(approved), "candidate_retirement_plan_required")
    with migration_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, False, reverse_origin_sha=reverse_origin_sha) as (evidence, recheck):
        return restored_baseline_locked(fd, previous, expected, history_fd, nonce, approved,
                                        owner, group, evidence, recheck, probe)


def restored_baseline_locked(fd, previous, expected, history_fd, nonce, approved,
                             owner, group, evidence, recheck, probe, *, source_name=None, package_slot=None):
    """Use the caller's existing package and journal locks for native evidence."""
    plan = migration_plan(evidence)
    history = plan["history"]
    label = history["state"]
    need(sha(canonical(plan)) == approved and plan["archive_copy_supported"] is True,
         "candidate_retirement_plan_changed")
    target = archive_name(previous, history["digest"])
    completed = label == "recovery_complete"
    name = HISTORY_ROOT.name if source_name is None else source_name
    need(name in (HISTORY_ROOT.name, retired_name(previous, history["digest"])),
         "candidate_retirement_source_scope")
    need(package_slot is None or (source_name is not None and package_slot == UPDATE_PREFIX + expected),
         "candidate_retirement_probe_package_scope")
    active = os.open(ROOT.name if package_slot is None else package_slot, DIR_FLAGS, dir_fd=fd)
    try:
        manifest = verified_manifest(active, previous, owner, group)
        source = archive_read_files(history_fd, name, owner, group, completed)
        def check():
            recheck()
            need(verified_manifest(active, previous, owner, group) == manifest and
                 archive_read_files(history_fd, name, owner, group, completed) == source and
                 history_snapshot(history_fd, manifest, owner, group, journal_name=target) == history and
                 archive_read_files(history_fd, target, owner, group, completed) == source and
                 not any(n.startswith(ARCHIVE_SCRATCH) for n in os.listdir(history_fd)),
                 "candidate_retirement_archive_or_history_changed")
        check()
        original_review = json.loads(source["review.json"].decode("ascii"), object_pairs_hook=unique)
        expected_boot = original_review["boot"]
        expected_recovery = None
        if completed:
            report = json.loads(source["reboot-rollback/proposal.json"].decode("ascii"),
                                object_pairs_hook=unique)
            expected_boot = report["proposal"]["binding"]["current_boot"]
            expected_recovery = sha(source["reboot-rollback/transaction.json"])
        options = {} if source_name is None else {"journal_name": name}
        if package_slot is not None:
            options["package_slot"] = package_slot
        value = probe(active, previous, nonce, label, **options)
        need(type(value) is dict and set(value) == {"schema","nonce","state","history_state",
             "original_journal","recovery_journal","baseline","stages","changes_applied"} and
             type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce and
             value["state"] == "restored_baseline_observed" and value["history_state"] == label and
             value["original_journal"] == sha(source["transaction.json"]) and
             value["recovery_journal"] == expected_recovery and
             value["stages"] == list(PLAN_STAGES) and value["changes_applied"] is False,
             "candidate_retirement_probe_receipt")
        baseline = value["baseline"]
        need(type(baseline) is dict and set(baseline) == {"maintenance","boot","identity","device","udev"} and
             all(sha_value(baseline[k]) for k in ("maintenance","identity","device","udev")) and
             type(expected_boot) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", expected_boot) and
             baseline["boot"] == expected_boot and baseline["identity"] == original_review["identity"],
             "candidate_retirement_baseline_receipt")
        check()
        # The digest excludes the request nonce and binds the exact
        # observed current boot, terminal history and verified archive.
        reviewed = {"schema":1,"previous_manifest_sha256":previous,"manifest_sha256":expected,
                    "migration_plan_sha256":approved,"history":history,"archive":target,
                    "original_journal":value["original_journal"],"recovery_journal":expected_recovery,
                    "baseline":baseline,"stages":value["stages"]}
        return {"schema":1,"state":"candidate_restored_baseline_reviewed",
                "evidence":reviewed,"review_sha256":sha(canonical(reviewed)),
                "native_baseline_verified":True,"archive_verified":True,
                "source_history_retired":False,"retirement_supported":False,
                "kernel_exclusion_proven":False,"changes_applied":False,
                "future_boot_verified":False,"production_ready":False}
    finally:
        os.close(active)


RETIRED_PREFIX = HISTORY_ROOT.name + "-retired-"
RETIRE_CONFIRM = "RETIRE_VERIFIED_PRIMARY_TPM_BROKER_HISTORY"
RETIRE_EXCLUSION = "EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS"


def entry_exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def retired_name(previous, history):
    need(sha_value(previous) and sha_value(history), "candidate_retirement_digest")
    return RETIRED_PREFIX + previous + "-" + history


def retire_terminal_history(fd, previous, expected, history_fd, nonce, approved,
                            baseline_approval, confirmation, exclusion,
                            owner=0, group=0, parent_check=lambda: None,
                            history_check=lambda: None, probe=invoke_restored_probe, *, reverse_origin_sha=None):
    """Move the exact terminal journal to a distinct private retained sibling.

    The archive copy remains independent; the original inode is retained,
    not deleted or rewritten. All cooperating writers are excluded by
    existing shared journal locks, held across the native read-only probe
    and rename. The operator must additionally exclude every manager and
    consumer, including older clients and native host changes.
    """
    need(all(sha_value(x) for x in (nonce, approved, baseline_approval)) and
         confirmation == RETIRE_CONFIRM and exclusion == RETIRE_EXCLUSION,
         "candidate_retirement_confirmation")
    relocation = {"name": HISTORY_ROOT.name, "stamp": None}
    with migration_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, True, reverse_origin_sha=reverse_origin_sha,
                     relocation=relocation) as (evidence, recheck):
        fresh = restored_baseline_locked(fd, previous, expected, history_fd, nonce,
                                         approved, owner, group, evidence, recheck, probe)
        need(fresh["review_sha256"] == baseline_approval and
             fresh["native_baseline_verified"] is True and fresh["archive_verified"] is True,
             "candidate_retirement_baseline_changed")
        reviewed = fresh["evidence"]
        history = reviewed["history"]
        archive = reviewed["archive"]
        target = retired_name(previous, history["digest"])
        completed = history["state"] == "recovery_complete"
        active = os.open(ROOT.name, DIR_FLAGS, dir_fd=fd)
        try:
            manifest = verified_manifest(active, previous, owner, group)
            with history_locked(history_fd, archive, owner, group) as (_, archive_check):
                source = archive_read_files(history_fd, HISTORY_ROOT.name, owner, group, completed)
                original = os.open(HISTORY_ROOT.name, DIR_FLAGS, dir_fd=history_fd)
                try:
                    anchor = stamp(os.fstat(original))
                    need(anchor[:2] != stamp(os.stat(archive, dir_fd=history_fd,
                         follow_symlinks=False))[:2] and not entry_exists(history_fd, target),
                         "candidate_retirement_destination_exists")

                    def check(name):
                        recheck()
                        archive_check()
                        need(verified_manifest(active, previous, owner, group) == manifest and
                             stamp(os.stat(name, dir_fd=history_fd, follow_symlinks=False)) ==
                             stamp(os.fstat(original)) and stamp(os.fstat(original))[:8] == anchor[:8] and
                             history_snapshot(history_fd, manifest, owner, group, journal_name=archive) == history and
                             archive_read_files(history_fd, name, owner, group, completed) == source and
                             archive_read_files(history_fd, archive, owner, group, completed) == source and
                             not any(n.startswith(ARCHIVE_SCRATCH) for n in os.listdir(history_fd)),
                             "candidate_retirement_history_changed")

                    check(HISTORY_ROOT.name)
                    # NOREPLACE prevents overwrite even if a destination
                    # appears after the check. No copy/delete fallback.
                    publish_no_replace(history_fd, HISTORY_ROOT.name, target)
                    relocation.update(name=target, stamp=stamp(os.fstat(original)))
                    os.fsync(history_fd)
                    check(target)
                    need(not entry_exists(history_fd, HISTORY_ROOT.name),
                         "candidate_retirement_live_history_reappeared")
                finally:
                    os.close(original)
            return {"schema":1,"state":"candidate_history_retired",
                    "previous_manifest_sha256":previous,"manifest_sha256":expected,
                    "migration_plan_sha256":approved,"baseline_review_sha256":baseline_approval,
                    "history":history,"archive":archive,"retired_history":target,
                    "source_history_retired":True,"source_history_retained":True,
                    "source_history_rewritten":False,"archive_verified":True,
                    "working_history_absent":True,"native_baseline_verified":True,
                    "active_package_changed":False,"services_changed":False,
                    "activation_supported":False,"kernel_exclusion_proven":False,
                    "automatic_retry":False,"production_ready":False}
        finally:
            os.close(active)


COLD_ACTIVATE_CONFIRM = "ACTIVATE_REVIEWED_COLD_PRIMARY_TPM_BROKER_PACKAGE"


@contextmanager
def hold_retained_history(parent, name, owner, group):
    """Keep both root and child journal locks for a retained terminal tree."""
    with history_locked(parent, name, owner, group) as (fd, root_check):
        if "reboot-rollback" in os.listdir(fd):
            with history_locked(fd, "reboot-rollback", owner, group) as (_, child_check):
                def check():
                    root_check()
                    child_check()
                yield check
                check()
        else:
            yield root_check
            root_check()


@contextmanager
def cold_activation_pair(fd, previous, expected, history_fd, nonce, history_sha,
                         migration_approval, baseline_approval, owner, group,
                         parent_check, history_check, exclusive, probe):
    """Repeat the historical native baseline after journal retirement.

    No new code is executed until a later separately reviewed install.
    The old package, original journal and archive remain available.
    """
    need(all(sha_value(x) for x in (nonce, history_sha, migration_approval, baseline_approval)),
         "candidate_cold_activation_review_required")
    with update_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, False, exclusive) as (current, recheck_pair):
        need(current["history"]["state"] == "absent" and
             not current["verifier_only_compatible"] and
             bool(set(migration_domains(current["changed_files"])) - {"verifier"}),
             "candidate_cold_activation_live_history_or_scope")
        retained = retired_name(previous, history_sha)
        archive = archive_name(previous, history_sha)
        with hold_retained_history(history_fd, retained, owner, group) as retained_check, \
             hold_retained_history(history_fd, archive, owner, group) as archive_check:
            active = os.open(ROOT.name, DIR_FLAGS, dir_fd=fd)
            try:
                old_manifest = verified_manifest(active, previous, owner, group)
                history = history_snapshot(history_fd, old_manifest, owner, group, journal_name=retained)
                need(history["digest"] == history_sha and history["source_bindings_match"] is True and
                     history["state"] in ("rolled_back", "recovery_complete"),
                     "candidate_cold_activation_history_changed")
                completed = history["state"] == "recovery_complete"
                source = archive_read_files(history_fd, retained, owner, group, completed)
                need(stamp(os.stat(retained, dir_fd=history_fd, follow_symlinks=False))[:2] !=
                     stamp(os.stat(archive, dir_fd=history_fd, follow_symlinks=False))[:2],
                     "candidate_cold_activation_history_alias")
                historical = dict(current, history=history)

                def recheck(swapped=False):
                    recheck_pair(swapped)
                    retained_check()
                    archive_check()
                    need(not entry_exists(history_fd, HISTORY_ROOT.name) and
                         verified_manifest(active, previous, owner, group) == old_manifest and
                         history_snapshot(history_fd, old_manifest, owner, group, journal_name=retained) == history and
                         history_snapshot(history_fd, old_manifest, owner, group, journal_name=archive) == history and
                         archive_read_files(history_fd, retained, owner, group, completed) == source and
                         archive_read_files(history_fd, archive, owner, group, completed) == source and
                         not any(n.startswith(ARCHIVE_SCRATCH) for n in os.listdir(history_fd)),
                         "candidate_cold_activation_history_changed")

                recheck()
                fresh = restored_baseline_locked(fd, previous, expected, history_fd, nonce,
                            migration_approval, owner, group, historical, recheck, probe,
                            source_name=retained)
                need(fresh["review_sha256"] == baseline_approval and
                     fresh["native_baseline_verified"] is True and fresh["archive_verified"] is True,
                     "candidate_cold_activation_baseline_changed")
                reviewed = {"schema": 1, "previous_manifest_sha256": previous,
                            "manifest_sha256": expected, "history": history,
                            "migration_plan_sha256": migration_approval,
                            "baseline_review_sha256": baseline_approval,
                            "baseline": fresh["evidence"]["baseline"],
                            "retired_history": retained, "archive": archive,
                            "exchange_slot": current["exchange_slot"],
                            "changed_files": current["changed_files"],
                            "working_history_absent": True}
                recheck()
                yield reviewed, recheck
            finally:
                os.close(active)


def review_cold_activation(fd, previous, expected, history_fd, nonce, history_sha,
                           migration_approval, baseline_approval, owner=0, group=0,
                           parent_check=lambda: None, history_check=lambda: None,
                           probe=invoke_restored_probe):
    with cold_activation_pair(fd, previous, expected, history_fd, nonce, history_sha,
             migration_approval, baseline_approval, owner, group, parent_check,
             history_check, False, probe) as (evidence, recheck):
        recheck()
        return {"schema":1,"state":"candidate_cold_activation_reviewed",
                "evidence":evidence,"review_sha256":sha(canonical(evidence)),
                "changes_applied":False,"native_baseline_verified":True,
                "installer_executed":False,"kernel_exclusion_proven":False,
                "production_ready":False}


def activate_cold_package(fd, previous, expected, history_fd, nonce, history_sha,
                          migration_approval, baseline_approval, approved,
                          confirmation, exclusion, owner=0, group=0,
                          parent_check=lambda: None, history_check=lambda: None,
                          probe=invoke_restored_probe):
    """Exchange only the cold candidate bundle. Do not install the new runtime."""
    need(sha_value(approved) and confirmation == COLD_ACTIVATE_CONFIRM and
         exclusion == RETIRE_EXCLUSION, "candidate_cold_activation_confirmation")
    with cold_activation_pair(fd, previous, expected, history_fd, nonce, history_sha,
             migration_approval, baseline_approval, owner, group, parent_check,
             history_check, True, probe) as (evidence, recheck):
        need(sha(canonical(evidence)) == approved, "candidate_cold_activation_review_changed")
        recheck()
        exchange(fd, ROOT.name, evidence["exchange_slot"])
        os.fsync(fd)
        recheck(True)
        return {"schema":1,"state":"candidate_cold_package_activated",
                "previous_manifest_sha256":previous,"manifest_sha256":expected,
                "review_sha256":approved,"exchange_slot":evidence["exchange_slot"],
                "identity_sha256":evidence["baseline"]["identity"],
                "retired_history":evidence["retired_history"],"archive":evidence["archive"],
                "active_package_changed":True,"previous_package_retained":True,
                "history_retained":True,"working_history_absent":True,
                "fresh_install_review_required":True,"installer_executed":False,
                "services_changed":False,"identity_changed":False,
                "kernel_exclusion_proven":False,"automatic_retry":False,
                "production_ready":False}


COLD_RESTORE_CONFIRM = "RESTORE_REVIEWED_COLD_PRIMARY_TPM_BROKER_PACKAGE"


@contextmanager
def cold_restore_pair(fd, previous, expected, history_fd, nonce, history_sha,
                      migration_approval, baseline_approval, owner, group,
                      parent_check, history_check, exclusive, probe):
    """Reverse the cold exchange only after the working journal is absent.

    'previous' is the original historical package; 'expected' is the newer
    currently active package. Keep the old terminal journals in place.
    This never adopts an incomplete installation or runs the new package.
    """
    need(all(sha_value(x) for x in (nonce, history_sha, migration_approval, baseline_approval)),
         "candidate_cold_restore_review_required")
    # update_pair reverse expects active=expected and target=previous.
    # The exchange slot retains the *new* digest in its name.
    with update_pair(fd, expected, previous, history_fd, owner, group,
                     parent_check, history_check, True, exclusive) as (current, recheck_pair):
        need(current["history"]["state"] == "absent" and
             bool(set(migration_domains(current["changed_files"])) - {"verifier"}),
             "candidate_cold_restore_live_history_or_scope")
        retained = retired_name(previous, history_sha)
        archive = archive_name(previous, history_sha)
        slot = UPDATE_PREFIX + expected
        need(current["exchange_slot"] == slot, "candidate_cold_restore_slot")
        with hold_retained_history(history_fd, retained, owner, group) as rc, \
             hold_retained_history(history_fd, archive, owner, group) as ac:
            old = os.open(slot, DIR_FLAGS, dir_fd=fd)
            try:
                old_manifest = verified_manifest(old, previous, owner, group)
                history = history_snapshot(history_fd, old_manifest, owner, group,
                                           journal_name=retained)
                need(history["digest"] == history_sha and history["source_bindings_match"] is True and
                     history["state"] in ("rolled_back", "recovery_complete"),
                     "candidate_cold_restore_history_changed")
                completed = history["state"] == "recovery_complete"
                source = archive_read_files(history_fd, retained, owner, group, completed)
                need(stamp(os.stat(retained, dir_fd=history_fd, follow_symlinks=False))[:2] !=
                     stamp(os.stat(archive, dir_fd=history_fd, follow_symlinks=False))[:2],
                     "candidate_cold_restore_history_alias")
                # Reconstruct the *original forward* review. The previous
                # migration and baseline hashes must still match exactly.
                historical = dict(current, previous_manifest_sha256=previous,
                                  manifest_sha256=expected, history=history,
                                  direction="forward", verifier_only_compatible=False)

                def recheck(swapped=False):
                    recheck_pair(swapped)
                    rc()
                    ac()
                    need(not entry_exists(history_fd, HISTORY_ROOT.name) and
                         verified_manifest(old, previous, owner, group) == old_manifest and
                         history_snapshot(history_fd, old_manifest, owner, group, journal_name=retained) == history and
                         history_snapshot(history_fd, old_manifest, owner, group, journal_name=archive) == history and
                         archive_read_files(history_fd, retained, owner, group, completed) == source and
                         archive_read_files(history_fd, archive, owner, group, completed) == source and
                         not any(n.startswith(ARCHIVE_SCRATCH) for n in os.listdir(history_fd)),
                         "candidate_cold_restore_history_changed")

                recheck()
                fresh = restored_baseline_locked(fd, previous, expected, history_fd, nonce,
                            migration_approval, owner, group, historical, recheck, probe,
                            source_name=retained, package_slot=slot)
                need(fresh["review_sha256"] == baseline_approval and
                     fresh["native_baseline_verified"] is True and fresh["archive_verified"] is True,
                     "candidate_cold_restore_baseline_changed")
                evidence = {"schema": 1, "direction": "restore_original",
                            "active_manifest_sha256": expected, "target_manifest_sha256": previous,
                            "migration_plan_sha256": migration_approval,
                            "baseline_review_sha256": baseline_approval,
                            "history": history, "baseline": fresh["evidence"]["baseline"],
                            "archive": archive, "retired_history": retained,
                            "exchange_slot": slot, "changed_files": current["changed_files"],
                            "working_history_absent": True}
                recheck()
                yield evidence, recheck
            finally:
                os.close(old)


def review_cold_restore(fd, previous, expected, history_fd, nonce, history_sha,
                        migration_approval, baseline_approval, owner=0, group=0,
                        parent_check=lambda: None, history_check=lambda: None,
                        probe=invoke_restored_probe):
    with cold_restore_pair(fd, previous, expected, history_fd, nonce, history_sha,
             migration_approval, baseline_approval, owner, group, parent_check,
             history_check, False, probe) as (evidence, recheck):
        recheck()
        return {"schema":1,"state":"candidate_cold_restore_reviewed",
                "evidence":evidence,"review_sha256":sha(canonical(evidence)),
                "native_baseline_verified":True,"changes_applied":False,
                "installer_executed":False,"kernel_exclusion_proven":False,
                "production_ready":False}


def restore_cold_package(fd, previous, expected, history_fd, nonce, history_sha,
                         migration_approval, baseline_approval, approved,
                         confirmation, exclusion, owner=0, group=0,
                         parent_check=lambda: None, history_check=lambda: None,
                         probe=invoke_restored_probe):
    need(sha_value(approved) and confirmation == COLD_RESTORE_CONFIRM and
         exclusion == RETIRE_EXCLUSION, "candidate_cold_restore_confirmation")
    with cold_restore_pair(fd, previous, expected, history_fd, nonce, history_sha,
             migration_approval, baseline_approval, owner, group, parent_check,
             history_check, True, probe) as (evidence, recheck):
        need(sha(canonical(evidence)) == approved, "candidate_cold_restore_review_changed")
        recheck()
        exchange(fd, ROOT.name, evidence["exchange_slot"])
        os.fsync(fd)
        recheck(True)
        return {"schema":1,"state":"candidate_cold_package_restored",
                "manifest_sha256":previous,"replaced_manifest_sha256":expected,
                "review_sha256":approved,"exchange_slot":evidence["exchange_slot"],
                "identity_sha256":evidence["baseline"]["identity"],
                "retired_history":evidence["retired_history"],"archive":evidence["archive"],
                "active_package_changed":True,"newer_package_retained":True,
                "history_retained":True,"working_history_absent":True,
                "fresh_install_review_required":True,"installer_executed":False,
                "services_changed":False,"identity_changed":False,
                "kernel_exclusion_proven":False,"automatic_retry":False,
                "production_ready":False}


SWITCH_CONFIRM = "SWITCH_EXPERIMENTAL_PRIMARY_TPM_BROKER_PACKAGE"
SWITCH_BACK_CONFIRM = "RESTORE_EXPERIMENTAL_PRIMARY_TPM_BROKER_PACKAGE"
PACKAGE_EXCLUSION = "EXCLUDE_ALL_PRIMARY_TPM_BROKER_PACKAGE_MANAGERS"


def exchange(fd, left, right):
    """Single kernel exchange. No multi-rename or destructive fallback."""
    fn = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(fn is not None, "candidate_update_exchange_unavailable")
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                   ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(fd, os.fsencode(left), fd, os.fsencode(right), 2) != 0:
        raise OSError(ctypes.get_errno(), "candidate_update_exchange_refused")


def switch_update(fd, previous, expected, history_fd, approved, confirmation,
                  exclusion, owner=0, group=0, parent_check=lambda: None,
                  history_check=lambda: None, *, reverse=False):
    """Candidate package-only switch. Never modify or restart the installed broker.

    All executable managed transaction/runtime assets must be identical.
    The external operator must ensure no old or new manager is executing,
    including clients that predate the cooperative package-parent lock.
    Unknown outcomes require a fresh read-only review; never auto-retry.
    """
    need(type(reverse) is bool and sha_value(approved) and
         confirmation == (SWITCH_BACK_CONFIRM if reverse else SWITCH_CONFIRM) and
         exclusion == PACKAGE_EXCLUSION, "candidate_update_switch_confirmation")
    with update_pair(fd, previous, expected, history_fd, owner, group,
                     parent_check, history_check, reverse, True) as (evidence, recheck):
        need(evidence["verifier_only_compatible"] is True and
             sha(canonical(evidence)) == approved, "candidate_update_switch_review_changed")
        # Do not switch while an install or recovery is awaiting Apply.
        # Even if source bytes match, preserve the original approval context.
        need(evidence["history"]["state"] in ("absent", "installed", "rolled_back", "recovery_complete"),
             "candidate_update_switch_history_not_terminal")
        recheck()
        exchange(fd, ROOT.name, evidence["exchange_slot"])
        os.fsync(fd)
        recheck(True)
        return {"schema": 1, "state": "candidate_package_restored" if reverse else "candidate_package_switched",
                "previous_manifest_sha256": previous, "manifest_sha256": expected,
                "review_sha256": approved, "exchange_slot": evidence["exchange_slot"],
                "history": evidence["history"], "active_package_changed": True,
                "previous_package_retained": True, "journals_changed": False,
                "services_changed": False, "installer_executed": False,
                "native_host_verified": False, "kernel_exclusion_proven": False,
                "automatic_retry": False, "production_ready": False}


def invoke_verified(fd, expected, nonce, mode, request, timeout, runner):
    """Execute one fixed, independently verified package command."""
    need(type(nonce) is str and re.fullmatch(r"[a-f0-9]{64}", nonce),
         "candidate_package_nonce")
    before = verify(fd, expected)
    anchor = stamp(os.fstat(fd))
    def check_path():
        need(stamp(os.stat(str(ROOT), follow_symlinks=False)) == anchor and
             stamp(os.fstat(fd)) == anchor, "candidate_review_package_changed")
    check_path()
    result = runner(["/usr/bin/python3","-I","-B",
                     str(ROOT/"manage-primary-tpm-broker-candidate.py"),mode],
                    input=canonical(request), stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                    cwd="/", env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    check_path()
    need(verify(fd, expected) == before, "candidate_review_package_changed")
    check_path()
    need(type(result.stdout) is bytes and 0 < len(result.stdout) <= 8192,
         "candidate_review_receipt_size")
    return json.loads(result.stdout.decode("ascii"), object_pairs_hook=unique)


def invoke_readonly(fd, expected, nonce, prepared, runner):
    need(prepared is True or prepared is False or prepared in ("ids","installed","reboot","recovery"),
         "candidate_readonly_scope")
    if prepared is True or prepared in ("ids","installed","reboot","recovery"):
        request = {"version":1,"nonce":nonce}
        mode = ("--experimental-account-ids-json" if prepared == "ids" else
                "--experimental-installed-json" if prepared == "installed" else
                "--experimental-reboot-review-json" if prepared == "reboot" else
                "--experimental-recovery-prepared-json" if prepared == "recovery" else "--experimental-prepared-json")
    else:
        request = {"version":1,"nonce":nonce,"action":"review","maintenance":None,
                   "approval":None,"maintenance_confirmation":None,
                   "confirmation":None,"uid":None,"gid":None}
        mode = "--experimental-managed-json"
    return invoke_verified(fd, expected, nonce, mode, request, 300 if prepared else 120, runner)


def managed_review(fd, expected, nonce, runner=subprocess.run):
    value = invoke_readonly(fd, expected, nonce, False, runner)
    flags = ("journal_written","system_state_verified","kernel_exclusion_proven",
             "production_ready","cloud_delivery_verified","physical_tpm_verified",
             "automatic_retry")
    need(type(value) is dict and set(value) ==
         {"version","nonce","action","state","maintenance","approval","journal","uid","gid"} | set(flags)
         and type(value["version"]) is int and value["version"] == 1
         and value["nonce"] == nonce and value["action"] == "review"
         and value["state"] == "maintenance_reviewed"
         and type(value["maintenance"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["maintenance"])
         and all(value[key] is None for key in ("approval","journal","uid","gid"))
         and all(value[key] is False for key in flags), "candidate_review_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,
            "managed_review":value}


PLAN_STAGES = ("account","runtime","policy","device","udev_rule","unit","activation")


def prepared_review(fd, expected, nonce, runner=subprocess.run, installed=False):
    value = invoke_readonly(fd, expected, nonce, "installed" if installed else True, runner)
    native_flag = "native_installed_verified" if installed else "native_baseline_verified"
    journal_fields = {"journal"} if installed else set()
    def is_sha(x):
        return type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x)
    false_flags = ("journal_written","changes_applied","production_ready")
    need(type(value) is dict and set(value) ==
         {"version","nonce","state","maintenance","approval","plan","uid","gid",
          "baseline_gid","baseline_mode","target_mode","policy_sha",
          native_flag,"operator_exclusion_required"} | set(false_flags) | journal_fields and
         type(value["version"]) is int and value["version"] == 1 and value["nonce"] == nonce and
         value["state"] == ("installed_plan_verified" if installed else "prepared_plan_verified") and
         (not installed or is_sha(value["journal"])) and
         all(is_sha(value[k]) for k in ("maintenance","approval","policy_sha")) and
         all(type(value[k]) is int and 201 <= value[k] <= 999 for k in ("uid","gid")) and
         type(value["baseline_gid"]) is int and 0 <= value["baseline_gid"] < 4294967295 and
         value["baseline_gid"] != value["gid"] and
         type(value["baseline_mode"]) is int and value["baseline_mode"] in (0o600,0o660) and
         type(value["target_mode"]) is int and value["target_mode"] == 0o660 and
         value[native_flag] is True and value["operator_exclusion_required"] is True and
         all(value[k] is False for k in false_flags), "candidate_prepared_receipt")
    plan = value["plan"]
    need(type(plan) is dict and set(plan) == {"preview","stages"} and is_sha(plan["preview"]) and
         type(plan["stages"]) is list and len(plan["stages"]) == len(PLAN_STAGES),
         "candidate_prepared_plan")
    for name, step in zip(PLAN_STAGES,plan["stages"]):
        need(type(step) is dict and set(step) == {"name","before","after"} and
             step["name"] == name and is_sha(step["before"]) and is_sha(step["after"]) and
             step["before"] != step["after"], "candidate_prepared_plan")
    need(sha(canonical(plan)) == value["approval"], "candidate_prepared_plan_digest")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,
            "installed_review" if installed else "prepared_review":value}


def account_ids_review(fd, expected, nonce, runner=subprocess.run):
    value = invoke_readonly(fd, expected, nonce, "ids", runner)
    flags = ("reserved","file_ownership_verified","external_identity_verified",
             "journal_written","changes_applied","production_ready")
    need(type(value) is dict and set(value) ==
         {"version","nonce","state","maintenance","candidates","operator_exclusion_required"} | set(flags)
         and type(value["version"]) is int and value["version"] == 1 and value["nonce"] == nonce
         and value["state"] == "account_ids_observed" and
         type(value["maintenance"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["maintenance"])
         and value["operator_exclusion_required"] is True and all(value[k] is False for k in flags),
         "candidate_account_ids_receipt")
    candidates = value["candidates"]
    need(type(candidates) is list and len(candidates) <= 3 and
         all(type(n) is int and 201 <= n <= 999 for n in candidates) and
         candidates == sorted(set(candidates),reverse=True), "candidate_account_ids_values")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,"account_ids_review":value}


def prepare_managed(fd, expected, nonce, maintenance, selected, confirmation,
                    maintenance_confirmation, runner=subprocess.run, *, expected_identity=None):
    """Prepare the durable review only, never dispatch Apply or Rollback.

    Re-observe the proposed ID and maintenance digest immediately before
    invoking the existing root-only Prepare command. A refusal after
    dispatch may have left a journal; callers must inspect, not retry.
    """
    need(type(nonce) is str and re.fullmatch(r"[a-f0-9]{64}", nonce) and
         type(maintenance) is str and re.fullmatch(r"[a-f0-9]{64}", maintenance) and
         type(selected) is int and 201 <= selected <= 999 and
         confirmation == PREPARE_CONFIRM and maintenance_confirmation == MAINTENANCE_CONFIRM,
         "candidate_prepare_confirmation")
    need(expected_identity is None or sha_value(expected_identity), "candidate_install_identity_digest")
    fresh = account_ids_review(fd, expected, nonce, runner)["account_ids_review"]
    need(fresh["maintenance"] == maintenance and selected in fresh["candidates"],
         "candidate_prepare_review_changed")
    request = {"version":1,"nonce":nonce,"action":"prepare","maintenance":maintenance,
               "approval":None,"maintenance_confirmation":MAINTENANCE_CONFIRM,
               "confirmation":PREPARE_CONFIRM,"uid":selected,"gid":selected}
    if expected_identity is not None:
        request["expected_identity"] = expected_identity
    value = invoke_verified(fd, expected, nonce, "--experimental-managed-json",
                            request, 300, runner)
    flags = ("system_state_verified","kernel_exclusion_proven","production_ready",
             "cloud_delivery_verified","physical_tpm_verified","automatic_retry")
    need(type(value) is dict and set(value) ==
         {"version","nonce","action","state","maintenance","approval","journal","uid","gid",
          "journal_written"} | set(flags) and
         type(value["version"]) is int and value["version"] == 1 and
         value["nonce"] == nonce and value["action"] == "prepare" and
         value["state"] == "install_review_prepared" and value["maintenance"] == maintenance and
         type(value["approval"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["approval"]) and
         type(value["uid"]) is int and type(value["gid"]) is int and
         value["uid"] == value["gid"] == selected and value["journal"] is None and
         value["journal_written"] is True and all(value[k] is False for k in flags),
         "candidate_prepare_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,"managed_prepare":value}


def apply_managed(fd, expected, nonce, maintenance, approval, confirmation,
                  maintenance_confirmation, runner=subprocess.run, *, expected_identity=None):
    """Explicit first Apply of the exact, freshly reviewed current-boot plan.

    No retry, service restart outside the transaction, rollback, route change
    or recovery adoption. The underlying managed installer repeats its
    maintenance and stage checks under both exclusive locks.
    """
    need(all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x)
             for x in (nonce,maintenance,approval)) and
         confirmation == APPLY_CONFIRM and maintenance_confirmation == MAINTENANCE_CONFIRM,
         "candidate_apply_confirmation")
    need(expected_identity is None or sha_value(expected_identity), "candidate_install_identity_digest")
    fresh = prepared_review(fd, expected, nonce, runner)["prepared_review"]
    need(fresh["maintenance"] == maintenance and fresh["approval"] == approval,
         "candidate_apply_review_changed")
    request = {"version":1,"nonce":nonce,"action":"apply","maintenance":maintenance,
               "approval":approval,"maintenance_confirmation":MAINTENANCE_CONFIRM,
               "confirmation":APPLY_CONFIRM,"uid":None,"gid":None}
    if expected_identity is not None:
        request["expected_identity"] = expected_identity
    value = invoke_verified(fd, expected, nonce, "--experimental-managed-json",
                            request, 600, runner)
    false_flags = ("kernel_exclusion_proven","production_ready",
                   "cloud_delivery_verified","physical_tpm_verified","automatic_retry")
    need(type(value) is dict and set(value) ==
         {"version","nonce","action","state","maintenance","approval","journal","uid","gid",
          "journal_written","system_state_verified"} | set(false_flags) and
         type(value["version"]) is int and value["version"] == 1 and
         value["nonce"] == nonce and value["action"] == "apply" and value["state"] == "installed" and
         value["maintenance"] == maintenance and value["approval"] == approval and
         type(value["journal"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["journal"]) and
         value["uid"] is None and value["gid"] is None and
         value["journal_written"] is True and value["system_state_verified"] is True and
         all(value[k] is False for k in false_flags), "candidate_apply_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,"managed_apply":value}


COLD_PREPARE_CONFIRM = "PREPARE_COLD_PRIMARY_TPM_BROKER_INSTALL"
COLD_APPLY_CONFIRM = "APPLY_COLD_PRIMARY_TPM_BROKER_INSTALL"
COLD_REINSTALL_PREPARE = "PREPARE_ORIGINAL_PRIMARY_TPM_BROKER_REINSTALL"
COLD_REINSTALL_APPLY = "APPLY_ORIGINAL_PRIMARY_TPM_BROKER_REINSTALL"


@contextmanager
def retained_install_history(parent, package, digest, manifest, identity, owner, group):
    """Lock and independently verify a terminal original/archive pair."""
    retained = retired_name(package, digest)
    archive = archive_name(package, digest)
    with hold_retained_history(parent, retained, owner, group) as rc, \
         hold_retained_history(parent, archive, owner, group) as ac:
        history = history_snapshot(parent, manifest, owner, group, journal_name=retained)
        need(history["digest"] == digest and history["source_bindings_match"] is True and
             history["state"] in ("rolled_back", "recovery_complete") and
             stamp(os.stat(retained, dir_fd=parent, follow_symlinks=False))[:2] !=
             stamp(os.stat(archive, dir_fd=parent, follow_symlinks=False))[:2],
             "candidate_cold_install_retained_history")
        completed = history["state"] == "recovery_complete"
        source = archive_read_files(parent, retained, owner, group, completed)
        review = json.loads(source["review.json"].decode("ascii"), object_pairs_hook=unique)
        binding = json.loads(source["maintenance.json"].decode("ascii"), object_pairs_hook=unique)
        need(review["identity"] == identity, "candidate_cold_install_identity_changed")

        def check():
            rc()
            ac()
            need(history_snapshot(parent, manifest, owner, group, journal_name=retained) == history and
                 history_snapshot(parent, manifest, owner, group, journal_name=archive) == history and
                 archive_read_files(parent, retained, owner, group, completed) == source and
                 archive_read_files(parent, archive, owner, group, completed) == source,
                 "candidate_cold_install_retained_evidence_changed")

        check()
        yield review["id"], binding["approval"], check
        check()


@contextmanager
def cold_install_context(fd, previous, expected, history_fd, history_sha, identity_sha,
                         owner, group, parent_check, history_check, *,
                         restoring=False, newer_history_sha=None):
    """Verify the oriented package pair and lock retained journal trees.

    The live journal belongs to the installer; never lock it across the
    native subprocess. Historical and newer approvals cannot be reused.
    The operator must exclude all managers and consumers during migration.
    """
    need(all(sha_value(x) for x in (previous, expected, history_sha, identity_sha)) and
         previous != expected and type(restoring) is bool and
         (newer_history_sha is None or (restoring and sha_value(newer_history_sha))),
         "candidate_cold_install_scope")
    active_sha, inactive_sha = (previous, expected) if restoring else (expected, previous)
    anchor = directory(fd, owner, group)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        slot = UPDATE_PREFIX + expected

        def scope_check():
            need(not any(n.startswith(STAGE_PREFIX) for n in os.listdir(fd)) and
                 not any(n.startswith(ARCHIVE_SCRATCH) for n in os.listdir(history_fd)),
                 "candidate_cold_install_interrupted_review_required")
            if restoring and newer_history_sha is None:
                # The early restore path may omit newer history only if no
                # retained/archive trees exist for that package at all.
                need(not any(n.startswith((RETIRED_PREFIX + expected + "-",
                                           ARCHIVE_PREFIX + expected + "-"))
                             for n in os.listdir(history_fd)),
                     "candidate_cold_reinstall_newer_history_required")

        scope_check()
        active = os.open(ROOT.name, DIR_FLAGS, dir_fd=fd)
        try:
            inactive = os.open(slot, DIR_FLAGS, dir_fd=fd)
            try:
                active_stamp, inactive_stamp = stamp(os.fstat(active)), stamp(os.fstat(inactive))
                need(active_stamp[:2] != inactive_stamp[:2], "candidate_cold_install_package_alias")
                active_manifest = verified_manifest(active, active_sha, owner, group)
                inactive_manifest = verified_manifest(inactive, inactive_sha, owner, group)
                original_manifest = active_manifest if restoring else inactive_manifest
                newer_manifest = inactive_manifest if restoring else active_manifest
                changed = sorted(n for n in FILES if original_manifest["files"][n] != newer_manifest["files"][n])
                need(bool(set(migration_domains(changed)) - {"verifier"}),
                     "candidate_cold_install_scope")
                with ExitStack() as locks:
                    original_id, original_approval, original_check = locks.enter_context(
                        retained_install_history(history_fd, previous, history_sha,
                                                 original_manifest, identity_sha, owner, group))
                    ids, approvals, history_checks = {original_id}, {original_approval}, [original_check]
                    if newer_history_sha is not None:
                        new_id, new_approval, newer_check = locks.enter_context(
                            retained_install_history(history_fd, expected, newer_history_sha,
                                                     newer_manifest, identity_sha, owner, group))
                        need(new_id not in ids and new_approval not in approvals,
                             "candidate_cold_reinstall_history_alias")
                        ids.add(new_id)
                        approvals.add(new_approval)
                        history_checks.append(newer_check)

                    def check():
                        parent_check()
                        history_check()
                        scope_check()
                        for history_guard in history_checks:
                            history_guard()
                        need(directory(fd, owner, group) == anchor and
                             stamp(os.fstat(active)) == stamp(os.stat(ROOT.name, dir_fd=fd,
                                 follow_symlinks=False)) == active_stamp and
                             stamp(os.fstat(inactive)) == stamp(os.stat(slot, dir_fd=fd,
                                 follow_symlinks=False)) == inactive_stamp and
                             verified_manifest(active, active_sha, owner, group) == active_manifest and
                             verified_manifest(inactive, inactive_sha, owner, group) == inactive_manifest,
                             "candidate_cold_install_retained_evidence_changed")

                    def live(state, approval=None, journal_sha=None):
                        check()
                        if state == "absent":
                            need(not entry_exists(history_fd, HISTORY_ROOT.name),
                                 "candidate_cold_install_live_history_exists")
                            return
                        with hold_retained_history(history_fd, HISTORY_ROOT.name, owner, group):
                            observed = history_snapshot(history_fd, active_manifest, owner, group)
                            need(observed["state"] == state and observed["source_bindings_match"] is True,
                                 "candidate_cold_install_new_history_state")
                            with history_locked(history_fd, HISTORY_ROOT.name, owner, group) as (jfd, jc):
                                review, _ = history_json(jfd, "review.json", owner, group, 2*1024*1024)
                                binding, _ = history_json(jfd, "maintenance.json", owner, group, 4096)
                                need(review["identity"] == identity_sha and review["id"] not in ids and
                                     binding["approval"] == approval and approval not in approvals,
                                     "candidate_cold_install_new_review_binding")
                                if journal_sha is not None:
                                    _, actual = history_json(jfd, "transaction.json", owner, group)
                                    need(actual == journal_sha, "candidate_cold_install_new_journal_changed")
                                jc()
                        check()

                    check()
                    yield active, live, check
                    check()
            finally:
                os.close(inactive)
        finally:
            os.close(active)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


# Historical packages may predate expected_identity in the managed request.
# Use a fixed independently verified read-only identity observation, not a
# trial write followed by fallback. The old native coordinator binds its
# fresh reviewed identity to every guarded Apply stage.
IDENTITY_PROBE = r"""
import json
import os
from pathlib import Path
import re
import sys

if not (os.geteuid() == os.getegid() == 0 and sys.flags.isolated and sys.dont_write_bytecode):
    raise ValueError("broker_reinstall_identity_root_required")
raw = sys.stdin.buffer.read(4097)
request = json.loads(raw.decode("ascii"))
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
if (len(raw) > 4096 or type(request) is not dict or set(request) != {"nonce"} or
    type(request["nonce"]) is not str or not re.fullmatch(r"[a-f0-9]{64}", request["nonce"]) or
    raw != canonical(request)):
    raise ValueError("broker_reinstall_identity_request")
root = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
sys.path.insert(0, str(root))
import m365_tpm_broker_identity as identity
digest = identity.read_primary_snapshot().approval_digest()
if type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}", digest):
    raise ValueError("broker_reinstall_identity_unverified")
sys.stdout.buffer.write(canonical({"schema":1,"nonce":request["nonce"],
                                  "identity":digest,"changes_applied":False}))
"""


def invoke_identity_probe(active, expected, nonce, identity, runner=subprocess.run):
    need(sha_value(nonce) and sha_value(identity), "candidate_cold_reinstall_identity_scope")
    verified = verify(active, expected)
    anchor = stamp(os.fstat(active))
    def check():
        need(stamp(os.stat(str(ROOT), follow_symlinks=False)) ==
             stamp(os.fstat(active)) == anchor,
             "candidate_cold_reinstall_identity_package_changed")
    check()
    result = runner(["/usr/bin/python3", "-I", "-B", "-c", IDENTITY_PROBE],
                    input=canonical({"nonce":nonce}), stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=60, check=True, cwd="/",
                    env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    check()
    need(verify(active, expected) == verified, "candidate_cold_reinstall_identity_package_changed")
    check()
    raw = result.stdout
    need(type(raw) is bytes and 0 < len(raw) <= 4096, "candidate_cold_reinstall_identity_receipt")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(raw == canonical(value) and type(value) is dict and
         set(value) == {"schema","nonce","identity","changes_applied"} and
         type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce and
         value["identity"] == identity and value["changes_applied"] is False,
         "candidate_cold_reinstall_identity_changed")


def cold_install(fd, previous, expected, history_fd, nonce, history_sha, identity_sha,
                 maintenance, confirmation, maintenance_confirmation, exclusion, *,
                 selected=None, approval=None, owner=0, group=0,
                 parent_check=lambda: None, history_check=lambda: None, runner=subprocess.run,
                 restoring=False, newer_history_sha=None, identity_probe=invoke_identity_probe):
    """Prepare or apply a fresh plan; never reuse any retained approval."""
    need(type(restoring) is bool, "candidate_cold_install_scope")
    prepare_confirm = COLD_REINSTALL_PREPARE if restoring else COLD_PREPARE_CONFIRM
    apply_confirm = COLD_REINSTALL_APPLY if restoring else COLD_APPLY_CONFIRM
    preparing = confirmation == prepare_confirm
    need(all(sha_value(x) for x in (nonce, maintenance, identity_sha)) and
         maintenance_confirmation == MAINTENANCE_CONFIRM and exclusion == RETIRE_EXCLUSION and
         ((preparing and type(selected) is int and 201 <= selected <= 999 and approval is None) or
          (confirmation == apply_confirm and selected is None and sha_value(approval))),
         "candidate_cold_install_confirmation")
    active_sha = previous if restoring else expected
    with cold_install_context(fd, previous, expected, history_fd, history_sha, identity_sha,
                              owner, group, parent_check, history_check, restoring=restoring,
                              newer_history_sha=newer_history_sha) as (active, live, check):
        # The historical managed protocol is kept intact. Its native
        # coordinator verifies the fresh review identity during Apply.
        options = {} if restoring else {"expected_identity":identity_sha}
        if preparing:
            live("absent")
            if restoring:
                identity_probe(active, active_sha, nonce, identity_sha, runner)
                live("absent")
            result = prepare_managed(active, active_sha, nonce, maintenance, selected,
                        PREPARE_CONFIRM, maintenance_confirmation, runner, **options)
            receipt = result["managed_prepare"]
            live("prepared", receipt["approval"])
            state = "candidate_cold_reinstall_prepared" if restoring else "candidate_cold_install_prepared"
        else:
            live("prepared", approval)
            if restoring:
                identity_probe(active, active_sha, nonce, identity_sha, runner)
                live("prepared", approval)
            result = apply_managed(active, active_sha, nonce, maintenance, approval,
                        APPLY_CONFIRM, maintenance_confirmation, runner, **options)
            receipt = result["managed_apply"]
            live("installed", approval, receipt["journal"])
            state = "candidate_cold_reinstall_applied" if restoring else "candidate_cold_install_applied"
        if restoring:
            identity_probe(active, active_sha, nonce, identity_sha, runner)
            live("prepared", receipt["approval"]) if preparing else live("installed", approval, receipt["journal"])
        check()
        result = {"schema":1,"nonce":nonce,"state":state,
                "previous_manifest_sha256":expected if restoring else previous,"manifest_sha256":active_sha,
                "retired_history_sha256":history_sha,"identity_sha256":identity_sha,
                "managed_receipt":receipt,"previous_package_retained":True,
                "history_retained":True,"identity_verified":True,
                "runtime_installed":not preparing,"postfix_cutover_performed":False,
                "cloud_delivery_verified":False,"physical_tpm_verified":False,
                "kernel_exclusion_proven":False,"automatic_retry":False,"production_ready":False}
        if restoring:
            result.update(direction="reinstall_original", newer_history_sha256=newer_history_sha)
        return result


# Same-boot read-only inspection can use an independently verified older
# package too. Never run a newer coordinator against historical evidence.
INTERRUPTED_PROBE = r"""
import json
import os
from pathlib import Path
import sys

if not (os.geteuid() == os.getegid() == 0 and sys.flags.isolated and sys.dont_write_bytecode):
    raise ValueError("broker_interrupted_root_required")
root = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
sys.path.insert(0, str(root))
import m365_tpm_broker_installer as I
C, T, M = I.C, I.T, I.M
need = T.need
raw = sys.stdin.buffer.read(4097)
request = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
need(C.HERE == root and len(raw) <= 4096 and type(request) is dict and
     set(request) == {"nonce"} and T.sha(request["nonce"]) and raw == T.canonical(request),
     "broker_interrupted_request")
inspector = C.load_preview()
with C.files.open_trusted_directory(I.ROOT.parent) as parent:
    fd = os.open(I.ROOT.name, C.files.DIR_FLAGS, dir_fd=parent)
    try:
        anchor = C.files.directory_id(fd, 0, 0, 0o700)
        def check_path():
            current = os.stat(I.ROOT.name, dir_fd=parent, follow_symlinks=False)
            need(C.files.directory_id(fd, 0, 0, 0o700) == anchor and
                 (current.st_dev, current.st_ino) == anchor[:2],
                 "broker_interrupted_journal_changed")
        # Existing original journal, shared lock, no recovery child. The
        # reader's artifact set rejects incomplete preparation and scratch.
        with I.read_prepared(fd, check_path, installed=True) as record:
            state = record.read()
            need(state["phase"] in ("install", "rollback"),
                 "broker_interrupted_not_in_progress")
            review, pp = C.read_review(record)
            bound = C.files.read_regular(fd, I.BINDING, 0, 0, 0o600, I.MAX_BINDING)
            binding = json.loads(bound.decode("ascii"), object_pairs_hook=T.unique)
            approval, maintenance = state["approval"], binding["maintenance"]
            need(bound == I.binding_bytes(record, maintenance, approval) and
                 review["id"] == state["id"] and state["plan"]["preview"] == T.digest(review),
                 "broker_interrupted_review_binding")

            def guard(stage=None, direction=None):
                need((stage, direction) == (None, None), "broker_interrupted_read_only")
                record.check()
                I.verify_binding(record, bound)
                need(record.read() == state and C.read_review(record) == (review, pp) and
                     inspector.platform() == review["boot"] and
                     C.identity.read_primary_snapshot().approval_digest() == review["identity"],
                     "broker_interrupted_history_boot_or_identity_changed")
                inspector.postfix_evidence()
                record.check()

            def maintenance_check():
                sampled = M.native_review(inspector)
                need(sampled["digest"] == maintenance and
                     sampled["digest"] == T.digest(sampled["evidence"]) and
                     sampled["kernel_exclusion_proven"] is False and
                     sampled["operator_exclusion_required"] is True,
                     "broker_interrupted_maintenance_changed")

            guard()
            maintenance_check()
            with C.native_coordinator(review, pp, guard, inspector) as coordinator:
                need(coordinator.plan() == state["plan"], "broker_interrupted_plan_changed")
                def sample():
                    result = []
                    for index, item in enumerate(state["plan"]["stages"]):
                        coordinator.global_guard()
                        actual = T.observe(item, coordinator.probe)
                        if state["pending"] is None or item["name"] != state["pending"]["name"]:
                            need(actual == item["after" if index < state["completed"] else "before"],
                                 "broker_interrupted_unexpected_stage")
                        result.append({"name":item["name"],"fingerprint":actual})
                    coordinator.global_guard()
                    return result
                first = sample()
                need(sample() == first and coordinator.plan() == state["plan"],
                     "broker_interrupted_observation_changed")
            maintenance_check()
            guard()
            sys.stdout.buffer.write(T.canonical({
                "schema":1,"nonce":request["nonce"],"state":"interrupted_install_observed",
                "journal":state,"maintenance":maintenance,"identity":review["identity"],
                "boot":review["boot"],"observations":first,"changes_applied":False}))
    finally:
        os.close(fd)
"""


def interrupted_evidence(value, expected, nonce):
    """Independently validate every stage and derive rollback-only intent."""
    need(sha_value(expected) and sha_value(nonce) and type(value) is dict and
         set(value) == {"schema","nonce","state","journal","maintenance","identity",
                        "boot","observations","changes_applied"} and
         type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce and
         value["state"] == "interrupted_install_observed" and value["changes_applied"] is False and
         all(sha_value(value[k]) for k in ("maintenance","identity")) and
         type(value["boot"]) is str and str(uuid.UUID(value["boot"])) == value["boot"],
         "candidate_interrupted_receipt")
    cursor = value["journal"]
    need(type(cursor) is dict and type(cursor.get("id")) is str and
         re.fullmatch(r"[a-f0-9]{32}",cursor["id"]) and cursor.get("phase") in ("install","rollback") and
         "pending" in cursor, "candidate_interrupted_cursor")
    # Reuse exact plan/revision validation, then check the outstanding
    # intention separately. Never silently treat an incomplete cursor as final.
    history_cursor(dict(cursor, pending=None), cursor["id"])
    pending = cursor["pending"]
    count, phase = cursor["completed"], cursor["phase"]
    if pending is not None:
        need(type(pending) is dict and
             ((phase == "install" and count < len(PLAN_STAGES) and
               pending == {"name":PLAN_STAGES[count],"direction":"install"}) or
              (phase == "rollback" and count > 0 and
               pending == {"name":PLAN_STAGES[count-1],"direction":"rollback"})),
             "candidate_interrupted_pending")
    observed = value["observations"]
    need(type(observed) is list and len(observed) == len(PLAN_STAGES),
         "candidate_interrupted_observations")
    states = []
    for index, (item, stage) in enumerate(zip(observed,cursor["plan"]["stages"])):
        need(type(item) is dict and set(item) == {"name","fingerprint"} and
             item["name"] == stage["name"] and item["fingerprint"] in (stage["before"],stage["after"]),
             "candidate_interrupted_foreign_or_partial_stage")
        position = "after" if item["fingerprint"] == stage["after"] else "before"
        if pending is None or item["name"] != pending["name"]:
            need(position == ("after" if index < count else "before"),
                 "candidate_interrupted_unexpected_stage")
        states.append({"name":item["name"],"position":position,"fingerprint":item["fingerprint"]})
    effective = [item["name"] for item in states if item["position"] == "after"]
    pending_position = next((item["position"] for item in states
                            if pending is not None and item["name"] == pending["name"]), None)
    return {"schema":1,"manifest_sha256":expected,"journal_sha256":sha(canonical(cursor)),
            "approval":cursor["approval"],"review_sha256":cursor["plan"]["preview"],
            "identity_sha256":value["identity"],"maintenance_sha256":value["maintenance"],
            "boot":value["boot"],"transaction_id":cursor["id"],"phase":phase,
            "revision":cursor["revision"],"completed":count,"pending":pending,
            "pending_position":pending_position,"observations":states,
            "observed_installed":len(effective),"rollback_order":list(reversed(effective))}


def interrupted_review(fd, expected, nonce, runner=subprocess.run):
    """Read-only report, not execution permission. No automatic resume."""
    need(sha_value(nonce), "candidate_interrupted_nonce")
    verified = verify(fd, expected)
    anchor = stamp(os.fstat(fd))
    def check():
        need(stamp(os.stat(str(ROOT), follow_symlinks=False)) ==
             stamp(os.fstat(fd)) == anchor, "candidate_interrupted_package_changed")
    check()
    response = runner(["/usr/bin/python3","-I","-B","-c",INTERRUPTED_PROBE],
                      input=canonical({"nonce":nonce}), stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL, timeout=300, check=True, cwd="/",
                      env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    check()
    need(verify(fd, expected) == verified, "candidate_interrupted_package_changed")
    check()
    raw = response.stdout
    need(type(raw) is bytes and 0 < len(raw) <= 8192, "candidate_interrupted_receipt_size")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(raw == canonical(value), "candidate_interrupted_receipt_noncanonical")
    evidence = interrupted_evidence(value, expected, nonce)
    return {"schema":1,"nonce":nonce,"state":"candidate_interrupted_install_reviewed",
            "evidence":evidence,"review_sha256":sha(canonical(evidence)),
            "native_stage_observations_verified":True,"journal_written":False,
            "changes_applied":False,"rollback_supported":False,"resume_supported":False,
            "kernel_exclusion_proven":False,"automatic_retry":False,"production_ready":False}


# A new boot must never authorize the old device mutation or reuse its
# maintenance digest. Observe the historical package in read-only mode.
NEW_BOOT_INTERRUPTED_NATIVE = r"""
import json
import os
from pathlib import Path
import sys

if not (os.geteuid() == os.getegid() == 0 and sys.flags.isolated and sys.dont_write_bytecode):
    raise ValueError("broker_interrupted_reboot_root_required")
root = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
sys.path.insert(0, str(root))
import m365_tpm_broker_installer as I
import m365_tpm_broker_recovery_native as N
C, T, M = I.C, I.T, I.M
D, A = C.device, C.activation
need = T.need
def forbidden(*args, **kwargs):
    raise T.Refused("broker_interrupted_reboot_read_only")

def observe_interrupted_new_boot(record, inspector, nonce, review_target=False):
    # Native observation under caller-owned existing journal lock; no writes.
    need(T.sha(nonce) and type(review_target) is bool, "broker_interrupted_reboot_request")
    fd = record.fd
    state = record.read()
    need(state["phase"] in ("install", "rollback"),
         "broker_interrupted_reboot_not_in_progress")
    review, pp = C.read_review(record)
    a, p, d, activation = C.decode_review(review)
    bound = C.files.read_regular(fd, I.BINDING, 0, 0, 0o600, I.MAX_BINDING)
    binding = json.loads(bound.decode("ascii"), object_pairs_hook=T.unique)
    approval, historical_maintenance = state["approval"], binding["maintenance"]
    boot = inspector.platform()
    need(boot != review["boot"] and d.baseline.boot == review["boot"] and
         bound == I.binding_bytes(record, historical_maintenance, approval) and
         review["id"] == state["id"] and state["plan"]["preview"] == T.digest(review),
         "broker_interrupted_reboot_binding_or_boot")

    def guard():
        record.check()
        I.verify_binding(record, bound)
        need(record.read() == state and C.read_review(record) == (review, pp) and
             inspector.platform() == boot and
             C.identity.read_primary_snapshot().approval_digest() == review["identity"],
             "broker_interrupted_reboot_history_or_identity_changed")
        inspector.postfix_evidence()
        record.check()

    guard()
    with C.files.open_candidate_files(C.HERE, review["sources"], review["id"], forbidden) as files:
        coordinator = C.Coordinator(review, files, C.account.AccountStage(a, forbidden),
            C.policy.PolicyStage(p, pp, forbidden), D.DeviceStage(d, forbidden),
            A.ActivationStage(activation, forbidden), forbidden, forbidden, forbidden)
        need(coordinator.plan() == state["plan"], "broker_interrupted_reboot_plan_changed")

        def sample():
            guard()
            maintenance = M.native_review(inspector)
            need(maintenance["digest"] == T.digest(maintenance["evidence"]) and
                 maintenance["evidence"]["boot"] == boot and
                 maintenance["evidence"]["identity"] == review["identity"] and
                 maintenance["kernel_exclusion_proven"] is False and
                 maintenance["operator_exclusion_required"] is True,
                 "broker_interrupted_reboot_maintenance_unverified")
            actual = D.validate_evidence(D.observe_native())
            need(actual.boot == boot and actual.sysfs == d.baseline.sysfs and
                 actual.label == d.baseline.label and actual.uid == d.baseline.uid,
                 "broker_interrupted_reboot_device_identity_changed")
            # A reboot can reset the DAC or reapply the rule. Only
            # recognize the two reviewed logical ownership/mode pairs.
            # Never project the old inode onto the new device.
            before = actual._replace(gid=d.baseline.gid, mode=d.baseline.mode)
            after = actual._replace(gid=d.signer_gid, mode=0o660)
            need(before != after and actual in (before, after),
                 "broker_interrupted_reboot_foreign_device_dac")
            position = "before" if actual == before else "after"
            invocation = None
            observations = []
            for index, item in enumerate(state["plan"]["stages"]):
                guard()
                name = item["name"]
                if name == "device":
                    fingerprint = item[position]
                else:
                    fingerprint = T.observe(item, coordinator.probe)
                    if state["pending"] is None or name != state["pending"]["name"]:
                        need(fingerprint == item["after" if index < state["completed"] else "before"],
                             "broker_interrupted_reboot_persistent_stage_changed")
                    if name == "activation" and fingerprint == item["after"]:
                        status = A.show(A.command, A.KEYS)
                        need(A.active(status), "broker_interrupted_reboot_activation_unverified")
                        invocation = status["InvocationID"]
                observations.append({"name":name,"fingerprint":fingerprint})
            # Capture the complete rule inventory but do not assert
            # that the historical target DAC remains appropriate.
            inventory = N.V.udev_inventory()
            target_review = None
            if review_target:
                positions = [item["fingerprint"] == stage["after"] for item, stage in
                             zip(observations, state["plan"]["stages"])]
                count = sum(positions)
                need(positions == [index < count for index in range(len(T.STAGES))],
                     "broker_interrupted_reboot_target_nonprefix")
                account_installed = positions[T.STAGES.index("account")]
                rule_installed = positions[T.STAGES.index("udev_rule")]
                if not positions[T.STAGES.index("activation")]:
                    C.account.ensure_idle(a)
                rebased = D.validate(D.Spec(before,d.signer_uid,d.signer_gid))
                need(D.DeviceStage(rebased,forbidden).after == after,
                     "broker_interrupted_reboot_target_device_changed")
                rule_bytes = C.files.reviewed_payloads(C.HERE,review["sources"])["udev_rule"][C.files.RULE]
                normalized_rule = N.normalized_udev(inventory,rule_bytes,{rule_installed})
                group = N.normalized_group(a,before,{account_installed})
                target_review = {"target_device":before._asdict(),
                    "target_group_sha256":T.digest(group),"normalized_udev_sha256":normalized_rule,
                    "account_installed":account_installed,"rule_installed":rule_installed}
            need(D.observe_native() == actual and M.native_review(inspector) == maintenance,
                 "broker_interrupted_reboot_observation_changed")
            guard()
            result = {"maintenance":maintenance["digest"],"device":actual._asdict(),
                      "udev":T.digest(inventory),"invocation":invocation,
                      "observations":observations}
            if target_review is not None:
                result["target"] = target_review
            return result
        first = sample()
        need(sample() == first and coordinator.plan() == state["plan"],
             "broker_interrupted_reboot_observation_changed")
    guard()
    target = first.pop("target",None)
    result = {"schema":1,"nonce":nonce,"state":"interrupted_new_boot_observed",
        "journal":state,"previous_boot":review["boot"],"current_boot":boot,
        "historical_maintenance":historical_maintenance,"identity":review["identity"],
        "device_spec":{"baseline":d.baseline._asdict(),"signer_uid":d.signer_uid,
                       "signer_gid":d.signer_gid},"sample":first,"changes_applied":False}
    if target is not None:
        result["target"] = target
    return result
"""


NEW_BOOT_INTERRUPTED_PROBE = NEW_BOOT_INTERRUPTED_NATIVE + r"""
raw = sys.stdin.buffer.read(4097)
request = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
need(C.HERE == root and len(raw) <= 4096 and type(request) is dict and
     (set(request) == {"nonce"} or
      (set(request) == {"nonce","review_target"} and request["review_target"] is True)) and
     T.sha(request["nonce"]) and raw == T.canonical(request),
     "broker_interrupted_reboot_request")
inspector = C.load_preview()

with C.files.open_trusted_directory(I.ROOT.parent) as parent:
    fd = os.open(I.ROOT.name, C.files.DIR_FLAGS, dir_fd=parent)
    try:
        anchor = C.files.directory_id(fd, 0, 0, 0o700)
        def check_path():
            current = os.stat(I.ROOT.name, dir_fd=parent, follow_symlinks=False)
            need(C.files.directory_id(fd, 0, 0, 0o700) == anchor and
                 (current.st_dev, current.st_ino) == anchor[:2],
                 "broker_interrupted_reboot_journal_changed")

        with I.read_prepared(fd, check_path, installed=True) as record:
            result = observe_interrupted_new_boot(record, inspector, request["nonce"],
                                                   request.get("review_target", False))
            sys.stdout.buffer.write(T.canonical(result))
    finally:
        os.close(fd)
"""


def interrupted_new_boot_evidence(value, expected, nonce):
    """Recognize exact persistent stages and classify current-boot DAC.

    The logical device fingerprint is historical evidence, NOT a native
    fingerprint for this boot. The new device identity remains separate.
    No original plan or approval is changed and no rollback is authorized.
    """
    def valid_boot(value):
        return type(value) is str and str(uuid.UUID(value)) == value
    def device(value):
        need(type(value) is dict and set(value) ==
             {"boot","fsdev","inode","rdev","sysfs","label","uid","gid","mode"} and
             valid_boot(value["boot"]) and
             all(type(value[k]) is int and value[k] >= 0 for k in
                 ("fsdev","inode","rdev","uid","gid","mode")) and
             value["inode"] > 0 and value["rdev"] > 0 and value["uid"] == 0 and
             value["mode"] in (0o600,0o660) and type(value["sysfs"]) is str and
             value["sysfs"].startswith("/sys/devices/") and
             Path(value["sysfs"]).name == "tpmrm0" and
             not any(p in (".","..") for p in value["sysfs"].split("/")) and
             type(value["label"]) is str and re.fullmatch(
                 r"[A-Za-z0-9_]+:object_r:tpm_device_t:[A-Za-z0-9_.,:-]+",value["label"]),
             "candidate_interrupted_new_boot_device")
        return value

    need(sha_value(expected) and sha_value(nonce) and type(value) is dict and
         set(value) == {"schema","nonce","state","journal","previous_boot","current_boot",
                        "historical_maintenance","identity","device_spec","sample","changes_applied"} and
         type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce and
         value["state"] == "interrupted_new_boot_observed" and value["changes_applied"] is False and
         valid_boot(value["previous_boot"]) and valid_boot(value["current_boot"]) and
         value["previous_boot"] != value["current_boot"] and
         all(sha_value(value[k]) for k in ("historical_maintenance","identity")),
         "candidate_interrupted_new_boot_receipt")
    spec, sample = value["device_spec"], value["sample"]
    need(type(spec) is dict and set(spec) == {"baseline","signer_uid","signer_gid"} and
         all(type(spec[k]) is int and 201 <= spec[k] <= 999 for k in ("signer_uid","signer_gid")) and
         type(sample) is dict and set(sample) ==
         {"maintenance","device","udev","invocation","observations"} and
         sha_value(sample["maintenance"]) and sample["maintenance"] != value["historical_maintenance"] and
         sha_value(sample["udev"]), "candidate_interrupted_new_boot_sample")
    baseline, current = device(spec["baseline"]), device(sample["device"])
    need(baseline["boot"] == value["previous_boot"] and current["boot"] == value["current_boot"] and
         baseline["gid"] != spec["signer_gid"] and
         all(baseline[k] == current[k] for k in ("sysfs","label","uid")),
         "candidate_interrupted_new_boot_device_identity")
    def fingerprint(observation):
        return sha(canonical({"stage":"device","state":observation,
                             "signer_uid":spec["signer_uid"],"signer_gid":spec["signer_gid"]}))
    old_after = dict(baseline,gid=spec["signer_gid"],mode=0o660)
    new_before = dict(current,gid=baseline["gid"],mode=baseline["mode"])
    new_after = dict(current,gid=spec["signer_gid"],mode=0o660)
    need(current in (new_before,new_after), "candidate_interrupted_new_boot_device_dac")
    position = "before" if current == new_before else "after"
    old_stage = {"name":"device","before":fingerprint(baseline),"after":fingerprint(old_after)}
    current_stage = {"name":"device","before":fingerprint(new_before),"after":fingerprint(new_after)}
    cursor = value["journal"]
    need(type(cursor) is dict and type(cursor.get("plan")) is dict and
         type(cursor["plan"].get("stages")) is list and len(cursor["plan"]["stages"]) == len(PLAN_STAGES) and
         cursor["plan"]["stages"][PLAN_STAGES.index("device")] == old_stage and
         type(cursor.get("completed")) is int and 0 <= cursor["completed"] <= len(PLAN_STAGES),
         "candidate_interrupted_new_boot_plan")
    observed = sample["observations"]
    need(type(observed) is list and len(observed) == len(PLAN_STAGES),
         "candidate_interrupted_new_boot_observations")
    index = PLAN_STAGES.index("device")
    need(observed[index] == {"name":"device","fingerprint":old_stage[position]},
         "candidate_interrupted_new_boot_device_observation")
    # Reuse the strict same-boot receipt validator for all other stages.
    # Supply the committed logical device state only for validating cursor
    # structure. Retain the actually observed DAC separately and visibly.
    pending = cursor.get("pending")
    device_pending = type(pending) is dict and pending.get("name") == "device"
    cursor_position = "after" if index < cursor["completed"] else "before"
    logical = list(observed)
    if not device_pending:
        logical[index] = {"name":"device","fingerprint":old_stage[cursor_position]}
    normalized = {"schema":1,"nonce":nonce,"state":"interrupted_install_observed",
                  "journal":cursor,"maintenance":sample["maintenance"],"identity":value["identity"],
                  "boot":value["current_boot"],"observations":logical,"changes_applied":False}
    evidence = interrupted_evidence(normalized,expected,nonce)
    active = evidence["observations"][PLAN_STAGES.index("activation")]["position"] == "after"
    invocation = sample["invocation"]
    need((active and type(invocation) is str and re.fullmatch(r"[a-f0-9]{32}",invocation) and
          invocation != "0"*32) or (not active and invocation is None),
         "candidate_interrupted_new_boot_activation")
    evidence["observations"][index] = {"name":"device","position":position,
                                       "fingerprint":current_stage[position]}
    matches = device_pending or position == cursor_position
    # Do not present a rollback order as executable across boots. The
    # current DAC may differ from a durable cursor after udev replay.
    evidence.pop("rollback_order")
    evidence["observed_installed"] = sum(x["position"]=="after" for x in evidence["observations"])
    evidence.update(previous_boot=value["previous_boot"],historical_maintenance_sha256=value["historical_maintenance"],
                    historical_device=baseline,current_device=current,device_position=position,
                    device_cursor_matches=matches,current_device_stage=current_stage,
                    udev_inventory_sha256=sample["udev"],activation_invocation=invocation,
                    target_dac_independently_verified=False)
    return evidence


def interrupted_new_boot_review(fd, expected, nonce, runner=subprocess.run, *, approved=None):
    need(sha_value(nonce) and (approved is None or sha_value(approved)),
         "candidate_interrupted_new_boot_nonce")
    verified = verify(fd,expected)
    anchor = stamp(os.fstat(fd))
    def check():
        need(stamp(os.stat(str(ROOT),follow_symlinks=False)) == stamp(os.fstat(fd)) == anchor,
             "candidate_interrupted_new_boot_package_changed")
    check()
    request = {"nonce":nonce}
    if approved is not None:
        request["review_target"] = True
    response = runner(["/usr/bin/python3","-I","-B","-c",NEW_BOOT_INTERRUPTED_PROBE],
                      input=canonical(request),stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL,timeout=300,check=True,cwd="/",
                      env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    check()
    need(verify(fd,expected)==verified,"candidate_interrupted_new_boot_package_changed")
    check()
    raw = response.stdout
    need(type(raw) is bytes and 0 < len(raw) <= 16384,"candidate_interrupted_new_boot_receipt_size")
    value = json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(raw == canonical(value),"candidate_interrupted_new_boot_noncanonical")
    if approved is not None:
        need(type(value) is dict and "target" in value,"candidate_interrupted_target_missing")
        target = value["target"]
        observed = {k:v for k,v in value.items() if k != "target"}
        evidence = interrupted_new_boot_evidence(observed,expected,nonce)
        return interrupted_target_receipt(evidence,target,approved,nonce)
    evidence = interrupted_new_boot_evidence(value,expected,nonce)
    return {"schema":1,"nonce":nonce,"state":"candidate_interrupted_new_boot_reviewed",
            "evidence":evidence,"review_sha256":sha(canonical(evidence)),
            "journal_written":False,"changes_applied":False,"rollback_supported":False,
            "resume_supported":False,"target_dac_verified":False,"kernel_exclusion_proven":False,
            "physical_tpm_verified":False,"automatic_retry":False,"production_ready":False}


def interrupted_target_receipt(evidence, target, approved, nonce):
    """Bind native target review to the exact earlier read-only observation.

    Only an exact prefix of installed stages admits a conventional reverse
    plan. Do not authorize an alternative order for non-prefix states.
    """
    need(sha_value(approved) and sha_value(nonce) and
         sha(canonical(evidence)) == approved, "candidate_interrupted_target_review_changed")
    need(type(target) is dict and set(target) == {"target_device","target_group_sha256",
         "normalized_udev_sha256","account_installed","rule_installed"} and
         all(sha_value(target[k]) for k in ("target_group_sha256","normalized_udev_sha256")) and
         all(type(target[k]) is bool for k in ("account_installed","rule_installed")),
         "candidate_interrupted_target_schema")
    current, historical = evidence["current_device"], evidence["historical_device"]
    expected = dict(current,gid=historical["gid"],mode=historical["mode"])
    need(target["target_device"] == expected, "candidate_interrupted_target_device_changed")
    positions = [row["position"] == "after" for row in evidence["observations"]]
    count = sum(positions)
    need(positions == [i < count for i in range(len(PLAN_STAGES))],
         "candidate_interrupted_target_nonprefix")
    need(target["account_installed"] == positions[PLAN_STAGES.index("account")] and
         target["rule_installed"] == positions[PLAN_STAGES.index("udev_rule")],
         "candidate_interrupted_target_lifecycle")
    result = {"schema":1,"observation_sha256":approved,
              "manifest_sha256":evidence["manifest_sha256"],
              "historical_journal_sha256":evidence["journal_sha256"],
              "historical_approval":evidence["approval"],
              "identity_sha256":evidence["identity_sha256"],
              "current_boot":evidence["boot"],
              "current_maintenance_sha256":evidence["maintenance_sha256"],
              "current_device":current,"target_device":expected,
              "current_device_stage":evidence["current_device_stage"],
              "target_group_sha256":target["target_group_sha256"],
              "udev_inventory_sha256":evidence["udev_inventory_sha256"],
              "normalized_udev_sha256":target["normalized_udev_sha256"],
              "activation_invocation":evidence["activation_invocation"],
              "observations":evidence["observations"],"observed_installed":count,
              "reviewed_reverse_order":list(reversed(PLAN_STAGES[:count]))}
    return {"schema":1,"nonce":nonce,"state":"candidate_interrupted_new_boot_target_reviewed",
            "evidence":result,"target_review_sha256":sha(canonical(result)),
            "target_dac_reviewed":True,"target_group_verified":True,"udev_inventory_verified":True,
            "udev_rule_semantics_verified":False,"future_device_dac_verified":False,
            "journal_written":False,"changes_applied":False,"rollback_supported":False,
            "resume_supported":False,"kernel_exclusion_proven":False,"physical_tpm_verified":False,
            "automatic_retry":False,"production_ready":False}


INTERRUPTED_RECOVERY_PREFIX = HISTORY_ROOT.name + "-interrupted-recovery-"
INTERRUPTED_RECOVERY_WORK = "." + INTERRUPTED_RECOVERY_PREFIX + "work-"
INTERRUPTED_RECOVERY_PREPARE = "PREPARE_REVIEWED_INTERRUPTED_NEW_BOOT_RECOVERY"


def interrupted_recovery_bundle(source, manifest, expected, observation, approved, fresh):
    """Build a distinct boot-bound rollback-only cursor, never edit the original."""
    need(all(sha_value(x) for x in (expected, observation, approved)) and
         type(fresh) is dict and fresh.get("state") == "candidate_interrupted_new_boot_target_reviewed" and
         fresh.get("target_review_sha256") == approved and
         fresh.get("target_dac_reviewed") is True and fresh.get("target_group_verified") is True and
         fresh.get("udev_inventory_verified") is True and fresh.get("changes_applied") is False and
         fresh.get("journal_written") is False and fresh.get("rollback_supported") is False and
         fresh.get("production_ready") is False,
         "candidate_interrupted_recovery_target_review")
    target = fresh["evidence"]
    need(sha(canonical(target)) == approved and target["observation_sha256"] == observation and
         target["manifest_sha256"] == expected, "candidate_interrupted_recovery_target_changed")

    def load(name):
        raw = source[name]
        value = json.loads(raw.decode("ascii"),object_pairs_hook=unique)
        need(type(value) is dict and canonical(value) == raw,
             "candidate_interrupted_recovery_history_noncanonical")
        return value

    review, old, maintenance = (load(n) for n in
                               ("review.json","transaction.json","maintenance.json"))
    policy = sha(source["reviewed-policy.pp"])
    need(type(review.get("id")) is str and re.fullmatch(r"[a-f0-9]{32}",review["id"]) and
         old.get("phase") in ("install","rollback") and
         type(old.get("completed")) is int and "pending" in old,
         "candidate_interrupted_recovery_original_state")
    history_cursor(dict(old,pending=None),review["id"])
    pending,count = old["pending"],old["completed"]
    need(pending is None or
         (old["phase"] == "install" and count < len(PLAN_STAGES) and
          pending == {"name":PLAN_STAGES[count],"direction":"install"}) or
         (old["phase"] == "rollback" and count > 0 and
          pending == {"name":PLAN_STAGES[count-1],"direction":"rollback"}),
         "candidate_interrupted_recovery_original_intent")
    review_sha, old_sha = sha(source["review.json"]), sha(source["transaction.json"])
    need(set(maintenance) == {"schema","maintenance","approval","review","policy"} and
         type(maintenance["schema"]) is int and maintenance["schema"] == 1 and
         all(sha_value(maintenance[k]) for k in ("maintenance","approval","review","policy")) and
         maintenance["approval"] == old["approval"] == target["historical_approval"] and
         maintenance["review"] == old["plan"]["preview"] == review_sha and
         maintenance["policy"] == policy == review["policy"]["package_sha"] and
         old_sha == target["historical_journal_sha256"] and
         review["identity"] == target["identity_sha256"] and
         str(uuid.UUID(review["boot"])) == review["boot"] and
         str(uuid.UUID(target["current_boot"])) == target["current_boot"] != review["boot"] and
         sha_value(target["current_maintenance_sha256"]) and
         target["current_maintenance_sha256"] != maintenance["maintenance"],
         "candidate_interrupted_recovery_original_binding")
    sources = review["sources"]
    need(type(sources) is dict and set(sources) == set(HISTORY_SOURCES) | {"runtime/python3"} and
         all(sha_value(v) for v in sources.values()) and
         all(sources[name] == manifest["files"][asset]["sha256"]
             for name,asset in HISTORY_SOURCES.items()),
         "candidate_interrupted_recovery_sources")
    # Rebase only the device stage to this boot. All other fingerprints
    # must be the exact historical before/after pair.
    stages = [dict(stage) for stage in old["plan"]["stages"]]
    index = PLAN_STAGES.index("device")
    current_stage = target["current_device_stage"]
    need(type(current_stage) is dict and set(current_stage) == {"name","before","after"} and
         current_stage["name"] == "device" and
         all(sha_value(current_stage[k]) for k in ("before","after")) and
         current_stage["before"] != current_stage["after"] and current_stage != stages[index],
         "candidate_interrupted_recovery_rebased_device")
    stages[index] = current_stage
    observed, installed = target["observations"],target["observed_installed"]
    need(type(installed) is int and 0 <= installed <= len(PLAN_STAGES) and
         type(observed) is list and len(observed) == len(PLAN_STAGES) and
         target["reviewed_reverse_order"] == list(reversed(PLAN_STAGES[:installed])),
         "candidate_interrupted_recovery_order")
    for i, (row,stage) in enumerate(zip(observed,stages)):
        position = "after" if i < installed else "before"
        need(row == {"name":stage["name"],"position":position,"fingerprint":stage[position]},
             "candidate_interrupted_recovery_stage_changed")
    binding = {"schema":1,"manifest_sha256":expected,"transaction_id":old["id"],
               "original_journal_sha256":old_sha,"original_review_sha256":review_sha,
               "original_maintenance_sha256":sha(source["maintenance.json"]),
               "original_approval":old["approval"],"policy_sha256":policy,
               "observation_sha256":observation,"target_review_sha256":approved,
               "current_boot":target["current_boot"],"identity_sha256":review["identity"]}
    plan = {"preview":sha(canonical(binding)),"stages":stages}
    initial = {"schema":1,"id":old["id"],"plan":plan,"approval":sha(canonical(plan)),
               "phase":"rollback","completed":installed,"pending":None,"revision":0}
    history_cursor(initial,old["id"])
    need(initial["approval"] != old["approval"],"candidate_interrupted_recovery_plan_alias")
    proposal = {"schema":1,"state":"interrupted_new_boot_rollback_prepared_only",
                "binding":binding,"target":target,"plan":plan,
                "initial_completed":installed,"rollback_order":target["reviewed_reverse_order"],
                "rollback_supported":False,"resume_supported":False,"production_ready":False}
    return {"proposal":proposal,"digest":sha(canonical(proposal))},initial


def prepare_interrupted_recovery(fd, expected, history_fd, nonce, observation, approved,
                                 confirmation, exclusion, owner=0, group=0,
                                 parent_check=lambda: None, history_check=lambda: None,
                                 probe=interrupted_new_boot_review):
    """Publish a private sibling, preserving the original tree byte-for-byte.

    Caller holds the package-parent exclusive lock. Existing original shared
    lock prevents cooperating journal writers; external exclusion is required
    for older managers and unrelated native changes. Never start rollback.
    An incomplete scratch or existing recovery blocks all automatic retries.
    """
    need(all(sha_value(x) for x in (expected,nonce,observation,approved)) and
         confirmation == INTERRUPTED_RECOVERY_PREPARE and exclusion == RETIRE_EXCLUSION,
         "candidate_interrupted_recovery_confirmation")
    manifest = verified_manifest(fd,expected,owner,group)
    package_stamp = stamp(os.fstat(fd))
    parent_anchor = directory(history_fd,owner,group,exact=False)[:5]
    with history_locked(history_fd,HISTORY_ROOT.name,owner,group) as (original,original_check):
        source = archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False)
        old = json.loads(source["transaction.json"].decode("ascii"),object_pairs_hook=unique)
        need(type(old) is dict and type(old.get("id")) is str and re.fullmatch(r"[a-f0-9]{32}",old["id"]),
             "candidate_interrupted_recovery_original_state")
        target_name = INTERRUPTED_RECOVERY_PREFIX + old["id"]
        expected_entries = set()

        def check():
            parent_check()
            history_check()
            original_check()
            need(directory(history_fd,owner,group,exact=False)[:5] == parent_anchor and
                 stamp(os.fstat(fd)) == package_stamp and
                 verified_manifest(fd,expected,owner,group) == manifest and
                 archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False) == source,
                 "candidate_interrupted_recovery_evidence_changed")
            need(interrupted_recovery_entries(history_fd) == expected_entries,
                 "candidate_interrupted_recovery_existing_or_incomplete")

        def fresh():
            check()
            result = probe(fd,expected,nonce,approved=observation)
            need(result.get("nonce") == nonce,"candidate_interrupted_recovery_nonce")
            bundle = interrupted_recovery_bundle(source,manifest,expected,observation,approved,result)
            check()
            return bundle

        check()
        report, initial = fresh()
        files = {"proposal.json":canonical(report),"transaction.json":canonical(initial),
                 "transaction.lock":b""}
        need(len(files["proposal.json"]) <= 32768 and len(files["transaction.json"]) <= 32768,
             "candidate_interrupted_recovery_size")

        def verify_saved(name):
            with history_locked(history_fd,name,owner,group) as (child,child_check):
                need(set(os.listdir(child)) == set(files) and
                     all(history_private(child,n,owner,group,len(data)) == data
                         for n,data in files.items() if n != "transaction.lock"),
                     "candidate_interrupted_recovery_saved_changed")
                child_check()

        # Re-observe before any write. On publication failure preserve
        # scratch evidence instead of deleting or silently adopting it.
        need(fresh() == (report,initial),"candidate_interrupted_recovery_review_changed")
        scratch = INTERRUPTED_RECOVERY_WORK + uuid.uuid4().hex
        os.mkdir(scratch,0o700,dir_fd=history_fd)
        expected_entries.add(scratch)
        os.fsync(history_fd)
        check()
        work = os.open(scratch,DIR_FLAGS,dir_fd=history_fd)
        try:
            os.fchown(work,owner,group)
            os.fchmod(work,0o700)
            for name,data in sorted(files.items()):
                archive_write_file(work,name,data,owner,group)
            os.fsync(work)
            verify_saved(scratch)
            need(fresh() == (report,initial) and
                 stamp(os.stat(scratch,dir_fd=history_fd,follow_symlinks=False)) == stamp(os.fstat(work)),
                 "candidate_interrupted_recovery_review_changed")
            publish_no_replace(history_fd,scratch,target_name)
            expected_entries = {target_name}
            os.fsync(history_fd)
            verify_saved(target_name)
            need(stamp(os.stat(target_name,dir_fd=history_fd,follow_symlinks=False)) == stamp(os.fstat(work)),
                 "candidate_interrupted_recovery_destination_changed")
            check()
        finally:
            os.close(work)
        return {"schema":1,"nonce":nonce,"state":"candidate_interrupted_new_boot_recovery_prepared",
                "manifest_sha256":expected,"observation_sha256":observation,"target_review_sha256":approved,
                "original_journal_sha256":report["proposal"]["binding"]["original_journal_sha256"],
                "recovery_directory":target_name,"proposal_sha256":report["digest"],
                "recovery_journal_sha256":sha(canonical(initial)),"plan_sha256":initial["approval"],
                "completed":initial["completed"],"current_boot":report["proposal"]["binding"]["current_boot"],
                "identity_sha256":report["proposal"]["binding"]["identity_sha256"],
                "original_journal_unchanged":True,"recovery_journal_written":True,
                "changes_applied":False,"rollback_supported":False,"resume_supported":False,
                "kernel_exclusion_proven":False,"automatic_retry":False,"production_ready":False}


def interrupted_prepared_evidence(expected, name, saved, cursor):
    p = saved["proposal"]
    binding = p["binding"]
    return {"schema":1,"manifest_sha256":expected,"recovery_directory":name,
            "original_journal_sha256":binding["original_journal_sha256"],
            "proposal_sha256":saved["digest"],"proposal_file_sha256":sha(canonical(saved)),
            "recovery_journal_sha256":sha(canonical(cursor)),"plan_sha256":cursor["approval"],
            "observation_sha256":binding["observation_sha256"],
            "target_review_sha256":binding["target_review_sha256"],
            "current_boot":binding["current_boot"],"identity_sha256":binding["identity_sha256"],
            "maintenance_sha256":p["target"]["current_maintenance_sha256"],
            "completed":cursor["completed"],"rollback_order":p["rollback_order"]}


def interrupted_prepared_receipt(evidence, nonce):
    return {"schema":1,"nonce":nonce,"state":"candidate_interrupted_new_boot_recovery_reviewed",
            "evidence":evidence,"review_sha256":sha(canonical(evidence)),
            "initial_cursor_verified":True,"original_journal_unchanged":True,
            "journal_written":False,"changes_applied":False,"rollback_supported":False,
            "resume_supported":False,"kernel_exclusion_proven":False,
            "automatic_retry":False,"production_ready":False}


@contextmanager
def prepared_interrupted_recovery(fd, expected, history_fd, nonce, proposal_sha,
                                  journal_sha, owner, group, parent_check,
                                  history_check, probe):
    """Read only the exact previously published, untouched recovery journal.

    Keep both existing shared locks across native observations. Derive the
    proposal and initial cursor again from the original and fresh target;
    a self-consistent but changed saved proposal cannot authorize execution.
    """
    need(all(sha_value(x) for x in (expected,nonce,proposal_sha,journal_sha)),
         "candidate_interrupted_prepared_review_required")
    manifest = verified_manifest(fd,expected,owner,group)
    package_stamp = stamp(os.fstat(fd))
    parent_anchor = directory(history_fd,owner,group,exact=False)[:5]
    with history_locked(history_fd,HISTORY_ROOT.name,owner,group) as (_,original_check):
        source = archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False)
        original = json.loads(source["transaction.json"].decode("ascii"),object_pairs_hook=unique)
        need(type(original) is dict and type(original.get("id")) is str and
             re.fullmatch(r"[a-f0-9]{32}",original["id"]),
             "candidate_interrupted_recovery_original_state")
        name = INTERRUPTED_RECOVERY_PREFIX + original["id"]
        need(interrupted_recovery_entries(history_fd) == {name},
             "candidate_interrupted_prepared_evidence_changed")
        with history_locked(history_fd,name,owner,group) as (child,child_check):
            need(set(os.listdir(child)) == {"transaction.lock","proposal.json","transaction.json"},
                 "candidate_interrupted_prepared_artifacts")
            saved, saved_sha = history_json(child,"proposal.json",owner,group)
            cursor, cursor_sha = history_json(child,"transaction.json",owner,group)
            need(set(saved) == {"proposal","digest"} and type(saved["proposal"]) is dict and
                 saved["digest"] == proposal_sha == sha(canonical(saved["proposal"])) and
                 cursor_sha == journal_sha, "candidate_interrupted_prepared_digest_changed")
            p = saved["proposal"]
            binding = p["binding"]
            observation, target_sha = binding["observation_sha256"],binding["target_review_sha256"]
            need(all(sha_value(x) for x in (observation,target_sha)),
                 "candidate_interrupted_prepared_binding")
            history_cursor(cursor,original["id"])
            need(cursor["phase"] == "rollback" and cursor["revision"] == 0 and
                 cursor["completed"] == p["initial_completed"] and cursor["plan"] == p["plan"],
                 "candidate_interrupted_prepared_initial_required")

            def check():
                parent_check()
                history_check()
                original_check()
                child_check()
                need(directory(history_fd,owner,group,exact=False)[:5] == parent_anchor and
                     stamp(os.fstat(fd)) == package_stamp and
                     verified_manifest(fd,expected,owner,group) == manifest and
                     archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False) == source and
                     set(os.listdir(child)) == {"transaction.lock","proposal.json","transaction.json"} and
                     history_json(child,"proposal.json",owner,group) == (saved,saved_sha) and
                     history_json(child,"transaction.json",owner,group) == (cursor,cursor_sha) and
                     interrupted_recovery_entries(history_fd) == {name},
                     "candidate_interrupted_prepared_evidence_changed")

            def observe():
                check()
                fresh = probe(fd,expected,nonce,approved=observation)
                need(fresh.get("nonce") == nonce and
                     interrupted_recovery_bundle(source,manifest,expected,observation,target_sha,fresh)
                     == (saved,cursor), "candidate_interrupted_prepared_review_changed")
                check()

            observe()
            observe()
            evidence = interrupted_prepared_evidence(expected,name,saved,cursor)
            yield evidence, check
            check()


def review_prepared_interrupted_recovery(fd, expected, history_fd, nonce, proposal_sha,
                                        journal_sha, owner=0, group=0,
                                        parent_check=lambda: None, history_check=lambda: None,
                                        probe=interrupted_new_boot_review):
    with prepared_interrupted_recovery(fd,expected,history_fd,nonce,proposal_sha,journal_sha,
                 owner,group,parent_check,history_check,probe) as (evidence,check):
        check()
        return interrupted_prepared_receipt(evidence,nonce)


def discover_interrupted_recovery(fd, expected, history_fd, nonce, owner=0, group=0,
                                  parent_check=lambda: None, history_check=lambda: None,
                                  probe=interrupted_new_boot_review):
    """Discover only an absent or independently verified untouched sibling.

    Caller holds the shared package-parent lock. No digest supplied by a
    previous GUI session is needed, and no journal or lock file is created.
    Discovery is not an execution confirmation; all native checks and the
    exact explicit execute approval are still required later.
    """
    need(sha_value(expected) and sha_value(nonce),
         "candidate_interrupted_discovery_required")
    parent_check()
    history_check()
    manifest = verified_manifest(fd,expected,owner,group)
    package_stamp = stamp(os.fstat(fd))
    parent_anchor = directory(history_fd,owner,group,exact=False)[:5]
    with history_locked(history_fd,HISTORY_ROOT.name,owner,group) as (_,original_check):
        source = archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False)
        original = json.loads(source["transaction.json"].decode("ascii"),object_pairs_hook=unique)
        need(type(original) is dict and type(original.get("id")) is str and
             re.fullmatch(r"[a-f0-9]{32}",original["id"]) and
             original.get("phase") in ("install","rollback") and
             canonical(original) == source["transaction.json"],
             "candidate_interrupted_discovery_original")
        history_cursor(dict(original,pending=None),original["id"])
        name = INTERRUPTED_RECOVERY_PREFIX + original["id"]
        entries = interrupted_recovery_entries(history_fd)
        need(entries in (set(),{name}), "candidate_interrupted_discovery_competing_evidence")

        def check():
            parent_check()
            history_check()
            original_check()
            need(directory(history_fd,owner,group,exact=False)[:5] == parent_anchor and
                 stamp(os.fstat(fd)) == package_stamp and
                 verified_manifest(fd,expected,owner,group) == manifest and
                 archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False) == source and
                 interrupted_recovery_entries(history_fd) == entries,
                 "candidate_interrupted_discovery_changed")

        check()
        if not entries:
            check()
            return {"schema":1,"nonce":nonce,"state":"candidate_interrupted_recovery_absent",
                    "manifest_sha256":expected,"original_journal_sha256":sha(source["transaction.json"]),
                    "journal_written":False,"changes_applied":False,"rollback_supported":False,
                    "automatic_retry":False,"production_ready":False}

        with history_locked(history_fd,name,owner,group) as (child,child_check):
            need(set(os.listdir(child)) == {"transaction.lock","proposal.json","transaction.json"},
                 "candidate_interrupted_discovery_artifacts")
            saved, saved_sha = history_json(child,"proposal.json",owner,group)
            cursor, cursor_sha = history_json(child,"transaction.json",owner,group)
            need(set(saved) == {"proposal","digest"} and type(saved["proposal"]) is dict and
                 sha_value(saved["digest"]) and saved["digest"] == sha(canonical(saved["proposal"])) and
                 cursor.get("phase") == "rollback" and cursor.get("revision") == 0 and
                 cursor.get("pending") is None,
                 "candidate_interrupted_discovery_untouched_required")
            # Reuse the full existing validator; shared readers do not conflict.
            result = review_prepared_interrupted_recovery(fd,expected,history_fd,nonce,
                saved["digest"],cursor_sha,owner,group,parent_check=parent_check,
                history_check=history_check,probe=probe)
            child_check()
            check()
            need(history_json(child,"proposal.json",owner,group) == (saved,saved_sha) and
                 history_json(child,"transaction.json",owner,group) == (cursor,cursor_sha) and
                 result["evidence"]["proposal_file_sha256"] == saved_sha and
                 result["evidence"]["recovery_directory"] == name,
                 "candidate_interrupted_discovery_changed")
            child_check()
            check()
            return result


def interrupted_recovery_entries(history_fd):
    """Include every recovery-prefixed entry, even malformed names or symlinks."""
    return {n for n in os.listdir(history_fd)
            if n.startswith((INTERRUPTED_RECOVERY_PREFIX,INTERRUPTED_RECOVERY_WORK))}


def require_no_interrupted_recovery(history_fd):
    """Refuse competing mutation while independent recovery evidence exists."""
    need(not interrupted_recovery_entries(history_fd),
         "candidate_interrupted_recovery_requires_resolution")




INTERRUPTED_RECOVERY_EXECUTE = "EXECUTE_REVIEWED_INTERRUPTED_NEW_BOOT_RECOVERY"

# This fixed program runs only from an independently verified active package.
# The parent holds and passes its exclusive package-parent open description.
# It must release its shared journal readers before invoking this program.
INTERRUPTED_PROGRESS_REVIEW = "REVIEW_INTERRUPTED_RECOVERY_PROGRESS"
INTERRUPTED_PROGRESS_RESUME = "RESUME_REVIEWED_INTERRUPTED_RECOVERY_SAME_BOOT"


def interrupted_progress_bundle(source, manifest, expected, saved, cursor):
    """Rebuild the initial bundle from retained evidence, not a fresh live review."""
    need(type(saved) is dict and set(saved) == {"proposal","digest"} and
         type(saved["proposal"]) is dict and saved["digest"] == sha(canonical(saved["proposal"])),
         "candidate_interrupted_progress_proposal")
    proposal = saved["proposal"]
    binding = proposal["binding"]
    # This only verifies the immutable stored proposal against historical artifacts.
    # Fresh native fingerprints and maintenance evidence are mandatory separately.
    historical_target = {"state":"candidate_interrupted_new_boot_target_reviewed",
        "target_review_sha256":binding["target_review_sha256"],"evidence":proposal["target"],
        "target_dac_reviewed":True,"target_group_verified":True,"udev_inventory_verified":True,
        "changes_applied":False,"journal_written":False,"rollback_supported":False,"production_ready":False}
    rebuilt, initial = interrupted_recovery_bundle(source,manifest,expected,
        binding["observation_sha256"],binding["target_review_sha256"],historical_target)
    need(rebuilt == saved and type(cursor) is dict,"candidate_interrupted_progress_binding")
    history_cursor(dict(cursor,pending=None),initial["id"])
    count, pending, phase = cursor["completed"],cursor["pending"],cursor["phase"]
    need(phase in ("rollback","rolled_back") and 0 <= count <= initial["completed"] and
         (pending is None or (phase == "rollback" and count > 0 and
             pending == {"name":PLAN_STAGES[count-1],"direction":"rollback"})) and
         (phase != "rolled_back" or (count == 0 and pending is None)) and
         cursor["revision"] > 0 and
         cursor["revision"] == 2*(initial["completed"]-count)+int(pending is not None)+int(phase=="rolled_back") and
         cursor == dict(initial,completed=count,pending=pending,phase=phase,revision=cursor["revision"]),
         "candidate_interrupted_progress_cursor")
    return initial


def interrupted_progress_receipt(value, expected, nonce, name, saved, state, initial):
    """Independently validate all native positions and the progress approval digest."""
    need(type(value) is dict and set(value) == {"schema","nonce","result","journal"} and
         type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce and
         value["journal"] == state,"candidate_interrupted_progress_receipt")
    result = value["result"]
    flags = {"journal_written","changes_applied","automatic_retry","production_ready",
             "physical_tpm_verified","cloud_delivery_verified"}
    need(type(result) is dict and set(result) == {"schema","nonce","state","evidence",
         "review_sha256","resume_supported"} | flags and
         type(result["schema"]) is int and result["schema"] == 1 and result["nonce"] == nonce and
         result["state"] == "interrupted_recovery_progress_reviewed" and
         result["resume_supported"] is (state["phase"] == "rollback") and
         all(result[k] is False for k in flags),
         "candidate_interrupted_progress_receipt")
    evidence = result["evidence"]
    rows = evidence["observations"]
    need(type(rows) is list and len(rows) == len(PLAN_STAGES),
         "candidate_interrupted_progress_observations")
    pending, count = state["pending"],state["completed"]
    for i,(row,step) in enumerate(zip(rows,initial["plan"]["stages"])):
        need(type(row) is dict and set(row) == {"name","position","fingerprint"} and
             row["name"] == step["name"] and row["position"] in ("before","after") and
             row["fingerprint"] == step[row["position"]] and
             ((pending is not None and pending["name"] == step["name"]) or
              row["position"] == ("after" if i < count else "before")),
             "candidate_interrupted_progress_observation")
    remaining = [row["name"] for row in reversed(rows) if row["position"] == "after"]
    reconstructed = dict(interrupted_prepared_evidence(expected,name,saved,initial),
        initial_recovery_journal_sha256=sha(canonical(initial)),
        recovery_journal_sha256=sha(canonical(state)),phase=state["phase"],revision=state["revision"],
        completed=count,pending=pending,pending_position=None if pending is None else rows[count-1]["position"],
        observations=rows,remaining_mutations=remaining)
    need(evidence == reconstructed and result["review_sha256"] == sha(canonical(reconstructed)),
         "candidate_interrupted_progress_review_changed")
    return result


def interrupted_resume_receipt(value, nonce, saved, state, initial, review):
    need(type(value) is dict and set(value) == {"schema","nonce","result","journal"} and
         type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce,
         "candidate_interrupted_resume_receipt")
    result, final = value["result"],value["journal"]
    flags = {"automatic_retry","production_ready","future_device_dac_verified",
             "physical_tpm_verified","cloud_delivery_verified"}
    need(type(result) is dict and set(result) == {"state","review_sha256","proposal_sha256",
         "previous_journal_sha256","journal_sha256","restored_order","original_journal_unchanged"} | flags and
         result["state"] == "interrupted_recovery_resumed_verified_current_boot" and
         result["review_sha256"] == review["review_sha256"] and
         result["proposal_sha256"] == saved["digest"] and
         result["previous_journal_sha256"] == sha(canonical(state)) and
         result["restored_order"] == review["evidence"]["remaining_mutations"] and
         result["original_journal_unchanged"] is True and all(result[k] is False for k in flags),
         "candidate_interrupted_resume_receipt")
    need(final == dict(initial,phase="rolled_back",completed=0,revision=2*initial["completed"]+1) and
         result["journal_sha256"] == sha(canonical(final)),
         "candidate_interrupted_resume_final")
    return final


INTERRUPTED_RECOVERY_NATIVE_EXECUTE = NEW_BOOT_INTERRUPTED_NATIVE + r"""
from contextlib import contextmanager
import fcntl
import importlib.util

raw = sys.stdin.buffer.read(8193)
request = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
need(C.HERE == root and len(raw) <= 8192 and raw == T.canonical(request) and
     type(request) is dict and set(request) == {"manifest","nonce","proposal","journal","review",
         "confirmation","maintenance_confirmation","exclusion","package_parent_fd"} and
     all(T.sha(request[k]) for k in ("manifest","nonce","proposal","journal")) and
     ((request["confirmation"] == "REVIEW_INTERRUPTED_RECOVERY_PROGRESS" and
       request["review"] is None and request["maintenance_confirmation"] is None and request["exclusion"] is None) or
      (request["confirmation"] in ("EXECUTE_REVIEWED_INTERRUPTED_NEW_BOOT_RECOVERY",
                                   "RESUME_REVIEWED_INTERRUPTED_RECOVERY_SAME_BOOT") and
       T.sha(request["review"]) and request["maintenance_confirmation"] == M.CONFIRM and
       request["exclusion"] == "EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS")) and
     type(request["package_parent_fd"]) is int and request["package_parent_fd"] >= 3,
     "broker_interrupted_native_execute_request")
inherited = request["package_parent_fd"]
# flock on the same inherited open description preserves the lock even
# if the parent process exits. Never explicitly unlock it in this child.
fcntl.flock(inherited, fcntl.LOCK_EX | fcntl.LOCK_NB)
spec = importlib.util.spec_from_file_location("verified_interrupted_package",
                                             str(root / "verify-primary-tpm-broker-package.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
need(V.ROOT == root and V.HISTORY_ROOT == I.ROOT, "broker_interrupted_native_execute_paths")
inspector = C.load_preview()

@contextmanager
def locked_record(parent, name):
    fd = os.open(name, V.DIR_FLAGS, dir_fd=parent)
    try:
        anchor = C.files.directory_id(fd, 0, 0, 0o700)
        record = T.Journal(fd)
        with record.exclusive(create=False):
            def check():
                record.check()
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                lock = os.stat(T.LOCK, dir_fd=fd, follow_symlinks=False)
                need(C.files.directory_id(fd, 0, 0, 0o700) == anchor and
                     (named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid) == anchor and
                     lock.st_gid == 0, "broker_interrupted_native_execute_journal_path")
            check()
            yield record, check
            check()
    finally:
        os.close(fd)

with V.staging_parent(create=False) as (package_parent, package_parent_check), \
     V.history_parent() as (history, history_parent_check):
    need(V.stamp(os.fstat(inherited))[:5] == V.stamp(os.fstat(package_parent))[:5],
         "broker_interrupted_native_execute_package_parent")
    package = os.open(root.name, V.DIR_FLAGS, dir_fd=package_parent)
    try:
        manifest = V.verified_manifest(package, request["manifest"], 0, 0)
        package_stamp = V.stamp(os.fstat(package))

        def check_package():
            package_parent_check()
            history_parent_check()
            need(V.stamp(os.fstat(inherited))[:5] == V.stamp(os.fstat(package_parent))[:5] and
                 V.stamp(os.stat(root.name, dir_fd=package_parent, follow_symlinks=False)) ==
                 V.stamp(os.fstat(package)) == package_stamp and
                 V.verified_manifest(package, request["manifest"], 0, 0) == manifest,
                 "broker_interrupted_native_execute_package_changed")

        with locked_record(history, I.ROOT.name) as (original, original_check):
            historical = original.read()
            need(historical is not None and historical["phase"] in ("install", "rollback"),
                 "broker_interrupted_native_execute_original")
            name = V.INTERRUPTED_RECOVERY_PREFIX + historical["id"]
            need(V.interrupted_recovery_entries(history) == {name},
                 "broker_interrupted_native_execute_competing_evidence")

            def read_source():
                original_check()
                need(set(os.listdir(original.fd)) == set(V.ARCHIVE_ROOT_FILES) | {T.LOCK},
                     "broker_interrupted_native_execute_original_artifacts")
                source = {key: V.history_private(original.fd, key, 0, 0, limit)
                          for key, limit in V.ARCHIVE_ROOT_FILES.items()}
                source[T.LOCK] = b""
                return source

            source = read_source()
            with locked_record(history, name) as (child, child_check):
                saved, saved_sha = V.history_json(child.fd, "proposal.json", 0, 0)
                initial, initial_sha = V.history_json(child.fd, T.STATE, 0, 0)
                need(saved.get("digest") == request["proposal"] == T.digest(saved["proposal"]) and
                     initial_sha == request["journal"] and child.read() == initial,
                     "broker_interrupted_native_execute_digest")
                reviewing = request["confirmation"] == V.INTERRUPTED_PROGRESS_REVIEW
                resuming = request["confirmation"] == V.INTERRUPTED_PROGRESS_RESUME
                if reviewing or resuming:
                    V.interrupted_progress_bundle(source,manifest,request["manifest"],saved,initial)
                    need(not resuming or initial["phase"] == "rollback",
                         "broker_interrupted_progress_resume_cursor")
                else:
                    V.history_cursor(initial, historical["id"])
                    need(initial["phase"] == "rollback" and initial["revision"] == 0 and
                         initial["pending"] is None, "broker_interrupted_native_execute_initial")

                def anchors():
                    check_package()
                    original_check()
                    child_check()
                    need(read_source() == source and original.read() == historical and
                         V.interrupted_recovery_entries(history) == {name} and
                         set(os.listdir(child.fd)) == {T.LOCK,T.STATE,"proposal.json"} and
                         V.history_json(child.fd, "proposal.json", 0, 0) == (saved,saved_sha),
                         "broker_interrupted_native_execute_evidence_changed")

                class Recovery:
                    def __init__(self):
                        self.child = child

                    def read(self):
                        anchors()
                        cursor, unused = V.history_json(child.fd, T.STATE, 0, 0)
                        need(child.read() == cursor, "broker_interrupted_native_execute_cursor_changed")
                        return C.plain(saved), cursor

                recovery = Recovery()
                binding = saved["proposal"]["binding"]

                def fresh_review():
                    anchors()
                    need(recovery.read()[1] == initial, "broker_interrupted_native_execute_initial_changed")
                    observed = observe_interrupted_new_boot(original, inspector, request["nonce"], True)
                    target = observed.pop("target")
                    evidence = V.interrupted_new_boot_evidence(observed, request["manifest"], request["nonce"])
                    reviewed = V.interrupted_target_receipt(evidence, target, binding["observation_sha256"],
                                                           request["nonce"])
                    report, cursor = V.interrupted_recovery_bundle(source, manifest, request["manifest"],
                        binding["observation_sha256"], binding["target_review_sha256"], reviewed)
                    need((report,cursor) == (saved,initial),
                         "broker_interrupted_native_execute_fresh_changed")
                    anchors()
                    return V.interrupted_prepared_receipt(
                        V.interrupted_prepared_evidence(request["manifest"], name, report, cursor),
                        request["nonce"])

                anchors()
                if reviewing:
                    result = N.review_interrupted_native_progress(original,recovery,request["nonce"],
                        anchors,inspector=inspector)
                elif resuming:
                    result = N.resume_interrupted_native(original,recovery,request["nonce"],request["review"],
                        request["confirmation"],request["maintenance_confirmation"],request["exclusion"],
                        anchors,inspector=inspector)
                else:
                    result = N.execute_interrupted_native(original, recovery, request["nonce"], request["review"],
                        request["confirmation"], request["maintenance_confirmation"], request["exclusion"],
                        anchors, fresh_review, inspector=inspector)
                anchors()
                final = recovery.read()[1]
                need((final == initial if reviewing else result["journal_sha256"] == T.digest(final)),
                     "broker_interrupted_native_execute_final")
                sys.stdout.buffer.write(T.canonical({"schema":1,"nonce":request["nonce"],
                                                      "result":result,"journal":final}))
    finally:
        os.close(package)
"""


def interrupted_execute_receipt(value, evidence, approved, nonce, initial):
    """Validate the complete final cursor and exact reviewed reverse order."""
    need(type(value) is dict and set(value) == {"schema","nonce","result","journal"} and
         type(value["schema"]) is int and value["schema"] == 1 and value["nonce"] == nonce,
         "candidate_interrupted_execute_receipt")
    result, final = value["result"], value["journal"]
    false_flags = ("resume_supported","automatic_retry","production_ready",
                   "future_device_dac_verified","physical_tpm_verified","cloud_delivery_verified")
    need(type(result) is dict and set(result) == {"state","review_sha256","proposal_sha256",
         "initial_journal_sha256","journal_sha256","restored_order","original_journal_unchanged"} | set(false_flags) and
         result["state"] == "interrupted_rollback_verified_current_boot" and
         result["review_sha256"] == approved == sha(canonical(evidence)) and
         result["proposal_sha256"] == evidence["proposal_sha256"] and
         result["initial_journal_sha256"] == evidence["recovery_journal_sha256"] == sha(canonical(initial)) and
         result["restored_order"] == evidence["rollback_order"] and
         result["original_journal_unchanged"] is True and all(result[k] is False for k in false_flags) and
         type(final) is dict, "candidate_interrupted_execute_receipt")
    history_cursor(final,initial["id"])
    need(final == dict(initial,phase="rolled_back",completed=0,revision=2*initial["completed"]+1) and
         result["journal_sha256"] == sha(canonical(final)),
         "candidate_interrupted_execute_final")
    return final


def execute_prepared_interrupted_recovery(fd, expected, history_fd, package_parent_fd, nonce,
                                         proposal_sha, journal_sha, approved, confirmation,
                                         maintenance_confirmation, exclusion, parent_check=lambda: None,
                                         history_check=lambda: None, runner=subprocess.run,
                                         probe=interrupted_new_boot_review):
    """Explicit one-shot execution. Caller holds the exclusive package-parent lock."""
    need(all(sha_value(x) for x in (expected,nonce,proposal_sha,journal_sha,approved)) and
         confirmation == INTERRUPTED_RECOVERY_EXECUTE and
         maintenance_confirmation == MAINTENANCE_CONFIRM and exclusion == RETIRE_EXCLUSION,
         "candidate_interrupted_execute_confirmation")
    parent_check()
    history_check()
    manifest = verified_manifest(fd,expected,0,0)
    package_stamp = stamp(os.fstat(fd))
    need(stamp(os.stat(ROOT.name,dir_fd=package_parent_fd,follow_symlinks=False)) == package_stamp,
         "candidate_interrupted_execute_package_changed")
    with prepared_interrupted_recovery(fd,expected,history_fd,nonce,proposal_sha,journal_sha,
                                       0,0,parent_check,history_check,probe) as (evidence,check):
        need(sha(canonical(evidence)) == approved,"candidate_interrupted_execute_review_changed")
        source = archive_read_files(history_fd,HISTORY_ROOT.name,0,0,False)
        name = evidence["recovery_directory"]
        with history_locked(history_fd,name,0,0) as (child,child_check):
            saved, saved_sha = history_json(child,"proposal.json",0,0)
            initial, initial_sha = history_json(child,"transaction.json",0,0)
            need(saved_sha == evidence["proposal_file_sha256"] and initial_sha == journal_sha,
                 "candidate_interrupted_execute_initial_changed")
            child_check()
        check()
    # No original/child shared locks survive into the exclusive native bridge.
    request = {"manifest":expected,"nonce":nonce,"proposal":proposal_sha,"journal":journal_sha,
               "review":approved,"confirmation":confirmation,"maintenance_confirmation":maintenance_confirmation,
               "exclusion":exclusion,"package_parent_fd":package_parent_fd}
    response = runner(["/usr/bin/python3","-I","-B","-c",INTERRUPTED_RECOVERY_NATIVE_EXECUTE],
                      input=canonical(request),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                      timeout=900,check=True,cwd="/",pass_fds=(package_parent_fd,),
                      env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    parent_check()
    history_check()
    need(stamp(os.fstat(fd)) == stamp(os.stat(ROOT.name,dir_fd=package_parent_fd,follow_symlinks=False)) ==
         package_stamp and verified_manifest(fd,expected,0,0) == manifest,
         "candidate_interrupted_execute_package_changed")
    raw = response.stdout
    need(type(raw) is bytes and 0 < len(raw) <= 32768,"candidate_interrupted_execute_receipt_size")
    value = json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(raw == canonical(value),"candidate_interrupted_execute_noncanonical")
    final = interrupted_execute_receipt(value,evidence,approved,nonce,initial)
    with history_locked(history_fd,HISTORY_ROOT.name,0,0) as (_,original_check):
        need(archive_read_files(history_fd,HISTORY_ROOT.name,0,0,False) == source and
             interrupted_recovery_entries(history_fd) == {name},
             "candidate_interrupted_execute_original_changed")
        with history_locked(history_fd,name,0,0) as (child,child_check):
            need(set(os.listdir(child)) == {"transaction.lock","transaction.json","proposal.json"} and
                 history_json(child,"proposal.json",0,0) == (saved,saved_sha) and
                 history_json(child,"transaction.json",0,0) == (final,sha(canonical(final))),
                 "candidate_interrupted_execute_final_changed")
            child_check()
            original_check()
    parent_check()
    history_check()
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,
            "state":"candidate_interrupted_new_boot_recovery_executed",
            "execution":value["result"],"journal_written":True,
            "changes_applied":bool(evidence["completed"]),"production_ready":False}


def progress_interrupted_recovery(fd, expected, history_fd, package_parent_fd, nonce,
                                  proposal_sha=None,journal_sha=None,approved=None,confirmation=None,
                                  maintenance_confirmation=None,exclusion=None,
                                  parent_check=lambda: None,history_check=lambda: None,runner=subprocess.run,owner=0,group=0):
    """Caller holds exclusive package lock; review is read-only, resume is distinct."""
    resuming = confirmation == INTERRUPTED_PROGRESS_RESUME
    need(all(sha_value(x) for x in (expected,nonce)) and
         ((resuming and all(sha_value(x) for x in (proposal_sha,journal_sha,approved)) and
           maintenance_confirmation == MAINTENANCE_CONFIRM and exclusion == RETIRE_EXCLUSION) or
          (not resuming and all(x is None for x in (proposal_sha,journal_sha,approved,confirmation,
                                                   maintenance_confirmation,exclusion)))),
         "candidate_interrupted_progress_confirmation")
    parent_check()
    history_check()
    manifest = verified_manifest(fd,expected,owner,group)
    package_stamp = stamp(os.fstat(fd))

    def check_package():
        parent_check()
        history_check()
        need(stamp(os.fstat(fd)) == stamp(os.stat(ROOT.name,dir_fd=package_parent_fd,follow_symlinks=False)) ==
             package_stamp and verified_manifest(fd,expected,owner,group) == manifest,
             "candidate_interrupted_progress_package_changed")

    def snapshot():
        check_package()
        with history_locked(history_fd,HISTORY_ROOT.name,owner,group) as (_,original_check):
            source = archive_read_files(history_fd,HISTORY_ROOT.name,owner,group,False)
            historical = json.loads(source["transaction.json"].decode("ascii"),object_pairs_hook=unique)
            need(type(historical) is dict and type(historical.get("id")) is str and
                 re.fullmatch(r"[a-f0-9]{32}",historical["id"]),
                 "candidate_interrupted_progress_original")
            name = INTERRUPTED_RECOVERY_PREFIX + historical["id"]
            need(interrupted_recovery_entries(history_fd) == {name},
                 "candidate_interrupted_progress_competing_evidence")
            with history_locked(history_fd,name,owner,group) as (child,child_check):
                need(set(os.listdir(child)) == {"transaction.lock","proposal.json","transaction.json"},
                     "candidate_interrupted_progress_artifacts")
                saved,saved_sha = history_json(child,"proposal.json",owner,group)
                state,state_sha = history_json(child,"transaction.json",owner,group)
                initial = interrupted_progress_bundle(source,manifest,expected,saved,state)
                child_check()
                original_check()
                need(interrupted_recovery_entries(history_fd) == {name},
                     "candidate_interrupted_progress_competing_evidence")
            check_package()
            return source,name,saved,saved_sha,state,state_sha,initial

    before = snapshot()
    source,name,saved,saved_sha,state,state_sha,initial = before
    need(not resuming or (state["phase"] == "rollback" and proposal_sha == saved["digest"] and
         journal_sha == state_sha),"candidate_interrupted_progress_approval_changed")

    def invoke(mode, review=None):
        request = {"manifest":expected,"nonce":nonce,"proposal":saved["digest"],"journal":state_sha,
                   "review":review,"confirmation":mode,"package_parent_fd":package_parent_fd,
                   "maintenance_confirmation":maintenance_confirmation if review is not None else None,
                   "exclusion":exclusion if review is not None else None}
        check_package()
        response = runner(["/usr/bin/python3","-I","-B","-c",INTERRUPTED_RECOVERY_NATIVE_EXECUTE],
                          input=canonical(request),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=900,check=True,cwd="/",pass_fds=(package_parent_fd,),
                          env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
        check_package()
        raw = response.stdout
        need(type(raw) is bytes and 0 < len(raw) <= 32768,"candidate_interrupted_progress_receipt_size")
        value = json.loads(raw.decode("ascii"),object_pairs_hook=unique)
        need(raw == canonical(value),"candidate_interrupted_progress_noncanonical")
        return value

    review = interrupted_progress_receipt(invoke(INTERRUPTED_PROGRESS_REVIEW),
        expected,nonce,name,saved,state,initial)
    need(snapshot() == before,"candidate_interrupted_progress_changed")
    if not resuming:
        return review
    need(review["resume_supported"] is True and review["review_sha256"] == approved,
         "candidate_interrupted_progress_review_changed")
    value = invoke(INTERRUPTED_PROGRESS_RESUME,approved)
    final = interrupted_resume_receipt(value,nonce,saved,state,initial,review)
    need(snapshot() == (source,name,saved,saved_sha,final,sha(canonical(final)),initial),
         "candidate_interrupted_resume_final_changed")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,
            "state":"candidate_interrupted_recovery_resumed","execution":value["result"],
            "journal_written":True,"changes_applied":bool(review["evidence"]["remaining_mutations"]),
            "production_ready":False}


INTERRUPTED_ROLLBACK_CONFIRM = "ROLLBACK_REVIEWED_INTERRUPTED_PRIMARY_TPM_BROKER"

# Fixed adapter compatible with historical managed packages. The native
# maintenance lock and existing journal's exclusive lock remain held from
# re-observation through the last rollback commit.
INTERRUPTED_ROLLBACK = r"""
import json
import os
from pathlib import Path
import sys

if not (os.geteuid() == os.getegid() == 0 and sys.flags.isolated and sys.dont_write_bytecode):
    raise ValueError("broker_interrupted_root_required")
root = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
sys.path.insert(0, str(root))
import m365_tpm_broker_installer as I
C, T, M = I.C, I.T, I.M
need = T.need
raw = sys.stdin.buffer.read(8193)
request = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
need(C.HERE == root and len(raw) <= 8192 and type(request) is dict and
     set(request) == {"nonce","evidence","approval","confirmation","exclusion","maintenance_confirmation"} and
     T.sha(request["nonce"]) and T.sha(request["approval"]) and
     raw == T.canonical(request) and
     request["confirmation"] == "ROLLBACK_REVIEWED_INTERRUPTED_PRIMARY_TPM_BROKER" and
     request["exclusion"] == "EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS" and
     request["maintenance_confirmation"] == M.CONFIRM and
     T.digest(request["evidence"]) == request["approval"],
     "broker_interrupted_rollback_request")
evidence = request["evidence"]
maintenance = evidence["maintenance_sha256"]
inspector = C.load_preview()
with M.native_session(maintenance, M.CONFIRM, inspector, action="rollback") as active:
    with I.journal(existing_lock=True) as (record, check):
        fd = record.fd
        artifacts = {T.LOCK, T.STATE, C.REVIEW, C.POLICY_PACKAGE, I.BINDING}
        need(set(os.listdir(fd)) == artifacts, "broker_interrupted_artifacts")
        state = record.read()
        need(state is not None and state["phase"] in ("install","rollback") and
             T.digest(state) == evidence["journal_sha256"] and
             state["approval"] == evidence["approval"] and
             state["id"] == evidence["transaction_id"],
             "broker_interrupted_rollback_cursor_changed")
        # Also enforce group and canonical bytes on the original cursor.
        need(C.files.read_regular(fd, T.STATE, 0, 0, 0o600, T.MAX_STATE) == T.canonical(state),
             "broker_interrupted_cursor_metadata")
        review, pp = C.read_review(record)
        bound = C.files.read_regular(fd, I.BINDING, 0, 0, 0o600, I.MAX_BINDING)
        need(bound == I.binding_bytes(record, maintenance, state["approval"]) and
             review["id"] == state["id"] and state["plan"]["preview"] == T.digest(review) and
             review["boot"] == evidence["boot"] and review["identity"] == evidence["identity_sha256"],
             "broker_interrupted_rollback_binding_changed")
        original = state
        execution = False
        remaining = list(evidence["rollback_order"])

        def guard(stage=None, direction=None):
            need((stage, direction) == (None, None) or
                 (execution and stage in T.STAGES and direction == "rollback"),
                 "broker_interrupted_rollback_scope")
            check()
            I.verify_binding(record, bound)
            cursor = record.read()
            need(cursor is not None and cursor["id"] == original["id"] and
                 cursor["plan"] == original["plan"] and cursor["approval"] == original["approval"] and
                 (execution or cursor == original) and
                 C.read_review(record) == (review, pp) and
                 inspector.platform() == review["boot"] and
                 C.identity.read_primary_snapshot().approval_digest() == review["identity"] and
                 set(os.listdir(fd)) == artifacts,
                 "broker_interrupted_rollback_evidence_changed")
            active.guard(stage, direction)
            inspector.postfix_evidence()
            check()

        guard()
        with C.native_coordinator(review, pp, guard, inspector) as coordinator:
            need(coordinator.plan() == original["plan"], "broker_interrupted_rollback_plan_changed")
            def sample():
                result = []
                for index, item in enumerate(original["plan"]["stages"]):
                    coordinator.global_guard()
                    actual = T.observe(item, coordinator.probe)
                    position = "after" if actual == item["after"] else "before"
                    if original["pending"] is None or item["name"] != original["pending"]["name"]:
                        need(position == ("after" if index < original["completed"] else "before"),
                             "broker_interrupted_unexpected_stage")
                    result.append({"name":item["name"],"position":position,"fingerprint":actual})
                coordinator.global_guard()
                return result
            observed = sample()
            effective = [item["name"] for item in observed if item["position"] == "after"]
            pending_position = next((item["position"] for item in observed
                if original["pending"] is not None and item["name"] == original["pending"]["name"]), None)
            current = {"schema":1,"manifest_sha256":evidence["manifest_sha256"],
                "journal_sha256":T.digest(original),"approval":original["approval"],
                "review_sha256":original["plan"]["preview"],"identity_sha256":review["identity"],
                "maintenance_sha256":maintenance,"boot":review["boot"],"transaction_id":original["id"],
                "phase":original["phase"],"revision":original["revision"],"completed":original["completed"],
                "pending":original["pending"],"pending_position":pending_position,"observations":observed,
                "observed_installed":len(effective),"rollback_order":list(reversed(effective))}
            need(current == evidence and T.digest(current) == request["approval"] and
                 sample() == observed and coordinator.plan() == original["plan"],
                 "broker_interrupted_rollback_review_changed")
            initial = {item["name"]:item["fingerprint"] for item in observed}
            def probe(stage):
                actual = coordinator.probe(stage)
                if record.read() == original:
                    need(actual == initial[stage], "broker_interrupted_rollback_review_changed")
                return actual

            def mutate(stage, direction):
                need(direction == "rollback" and remaining and stage == remaining[0],
                     "broker_interrupted_rollback_order_changed")
                reviewed_stage = original["plan"]["stages"][T.STAGES.index(stage)]
                need(coordinator.probe(stage) == reviewed_stage["after"],
                     "broker_interrupted_rollback_review_changed")
                coordinator.mutate(stage, direction)
                need(coordinator.probe(stage) == reviewed_stage["before"],
                     "broker_interrupted_rollback_stage_unverified")
                # A previously pending rollback can complete its mutation
                # while the durable cursor still equals the initial cursor.
                # Advance only this observed fingerprint after verification;
                # the transaction engine must still commit the exact intent.
                initial[stage] = reviewed_stage["before"]
                remaining.pop(0)

            execution = True
            final = T.rollback(record, original["approval"], T.ROLLBACK,
                               coordinator.global_guard, probe, mutate)
            need(not remaining and final["phase"] == "rolled_back" and final["completed"] == 0 and
                 final["pending"] is None and final["id"] == original["id"] and
                 final["plan"] == original["plan"] and final["approval"] == original["approval"] and
                 final["revision"] > original["revision"] and record.read() == final,
                 "broker_interrupted_rollback_outcome_unverified")
            T.check_completed(final, coordinator.global_guard, coordinator.probe)
            guard()
        need(C.files.read_regular(fd, T.STATE, 0, 0, 0o600, T.MAX_STATE) == T.canonical(final),
             "broker_interrupted_rollback_final_metadata")
        guard()
        result = {"schema":1,"nonce":request["nonce"],"state":"interrupted_install_rolled_back",
                  "review_sha256":request["approval"],"previous_journal":T.digest(original),
                  "journal":final,"identity":review["identity"],"boot":review["boot"],
                  "restored_order":evidence["rollback_order"],"native_baseline_verified":True,
                  "automatic_retry":False,"production_ready":False}
sys.stdout.buffer.write(T.canonical(result))
"""


def interrupted_rollback_receipt(value, evidence, approved, nonce):
    need(type(value) is dict and set(value) == {"schema","nonce","state","review_sha256",
         "previous_journal","journal","identity","boot","restored_order","native_baseline_verified",
         "automatic_retry","production_ready"} and type(value["schema"]) is int and
         value["schema"] == 1 and value["nonce"] == nonce and
         value["state"] == "interrupted_install_rolled_back" and
         value["review_sha256"] == approved and value["previous_journal"] == evidence["journal_sha256"] and
         value["identity"] == evidence["identity_sha256"] and value["boot"] == evidence["boot"] and
         value["restored_order"] == evidence["rollback_order"] and
         value["native_baseline_verified"] is True and value["automatic_retry"] is False and
         value["production_ready"] is False, "candidate_interrupted_rollback_receipt")
    final = value["journal"]
    need(type(final) is dict, "candidate_interrupted_rollback_final")
    history_cursor(final, evidence["transaction_id"])
    need(final["phase"] == "rolled_back" and final["completed"] == 0 and
         final["approval"] == evidence["approval"] and final["plan"]["preview"] == evidence["review_sha256"] and
         final["revision"] > evidence["revision"] and sha(canonical(final)) != evidence["journal_sha256"],
         "candidate_interrupted_rollback_final")
    return sha(canonical(final))


def rollback_interrupted(fd, expected, nonce, approved, confirmation, exclusion,
                         maintenance_confirmation, runner=subprocess.run):
    """Explicit rollback only, no resume-install path or automatic retry."""
    need(all(sha_value(x) for x in (expected,nonce,approved)) and
         confirmation == INTERRUPTED_ROLLBACK_CONFIRM and exclusion == RETIRE_EXCLUSION and
         maintenance_confirmation == MAINTENANCE_CONFIRM, "candidate_interrupted_rollback_confirmation")
    fresh = interrupted_review(fd, expected, nonce, runner)
    evidence = fresh["evidence"]
    need(fresh["review_sha256"] == approved and sha(canonical(evidence)) == approved,
         "candidate_interrupted_rollback_review_changed")
    verified = verify(fd, expected)
    anchor = stamp(os.fstat(fd))
    def check():
        need(stamp(os.stat(str(ROOT), follow_symlinks=False)) == stamp(os.fstat(fd)) == anchor,
             "candidate_interrupted_package_changed")
    check()
    request = {"nonce":nonce,"evidence":evidence,"approval":approved,"confirmation":confirmation,
               "exclusion":exclusion,"maintenance_confirmation":maintenance_confirmation}
    response = runner(["/usr/bin/python3","-I","-B","-c",INTERRUPTED_ROLLBACK],
                      input=canonical(request), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                      timeout=600, check=True, cwd="/",
                      env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    check()
    need(verify(fd, expected) == verified, "candidate_interrupted_package_changed")
    check()
    raw = response.stdout
    need(type(raw) is bytes and 0 < len(raw) <= 8192, "candidate_interrupted_rollback_receipt_size")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    need(raw == canonical(value), "candidate_interrupted_rollback_noncanonical")
    final_sha = interrupted_rollback_receipt(value, evidence, approved, nonce)
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,
            "state":"candidate_interrupted_install_rolled_back","review_sha256":approved,
            "previous_journal_sha256":evidence["journal_sha256"],"journal_sha256":final_sha,
            "identity_sha256":evidence["identity_sha256"],"restored_order":evidence["rollback_order"],
            "native_baseline_verified":True,"journal_written":True,"runtime_restored":True,
            "resume_supported":False,"kernel_exclusion_proven":False,
            "automatic_retry":False,"production_ready":False}


def installed_review(fd, expected, nonce, runner=subprocess.run):
    return prepared_review(fd, expected, nonce, runner, installed=True)


def rollback_managed(fd, expected, nonce, maintenance, approval, journal,
                     confirmation, maintenance_confirmation, runner=subprocess.run):
    """Only a fully installed, exact same-boot journal is eligible here."""
    need(all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x)
             for x in (nonce,maintenance,approval,journal)) and
         confirmation == ROLLBACK_CONFIRM and maintenance_confirmation == MAINTENANCE_CONFIRM,
         "candidate_rollback_confirmation")
    fresh = installed_review(fd, expected, nonce, runner)["installed_review"]
    need((fresh["maintenance"],fresh["approval"],fresh["journal"]) ==
         (maintenance,approval,journal), "candidate_rollback_review_changed")
    request = {"version":1,"nonce":nonce,"action":"rollback","maintenance":maintenance,
               "approval":approval,"maintenance_confirmation":MAINTENANCE_CONFIRM,
               "confirmation":ROLLBACK_CONFIRM,"uid":None,"gid":None,
               "expected_journal":journal}
    value = invoke_verified(fd, expected, nonce, "--experimental-managed-json",
                            request, 600, runner)
    false_flags = ("kernel_exclusion_proven","production_ready",
                   "cloud_delivery_verified","physical_tpm_verified","automatic_retry")
    need(type(value) is dict and set(value) ==
         {"version","nonce","action","state","maintenance","approval","journal","uid","gid",
          "journal_written","system_state_verified"} | set(false_flags) and
         type(value["version"]) is int and value["version"] == 1 and
         value["nonce"] == nonce and value["action"] == "rollback" and value["state"] == "rolled_back" and
         value["maintenance"] == maintenance and value["approval"] == approval and
         type(value["journal"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["journal"]) and
         value["journal"] != journal and value["uid"] is None and value["gid"] is None and
         value["journal_written"] is True and value["system_state_verified"] is True and
         all(value[k] is False for k in false_flags), "candidate_rollback_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,"managed_rollback":value}


def reboot_review(fd, expected, nonce, runner=subprocess.run, prepared=False):
    need(type(prepared) is bool, "candidate_reboot_review_scope")
    value = invoke_readonly(fd, expected, nonce, "recovery" if prepared else "reboot", runner)
    extra = {"recovery_journal","completed","original_journal_unchanged"} if prepared else set()
    hashes = ("maintenance","install_approval","install_journal","target_review","proposal",
              "reverse_plan","current_device","target_device")
    false_flags = ("journal_written","changes_applied","rollback_supported",
                   "future_device_dac_verified","udev_rule_semantics_verified",
                   "kernel_exclusion_proven","production_ready")
    need(type(value) is dict and set(value) ==
         {"version","nonce","state","previous_boot","current_boot","current_gid","current_mode",
          "target_gid","target_mode","rollback_order","operator_exclusion_required"} |
         set(hashes) | set(false_flags) | extra and
         type(value["version"]) is int and value["version"] == 1 and value["nonce"] == nonce and
         value["state"] == ("recovery_prepared_verified" if prepared else "new_boot_rollback_reviewed") and
         (not prepared or (type(value["recovery_journal"]) is str and
          re.fullmatch(r"[a-f0-9]{64}",value["recovery_journal"]) and
          value["recovery_journal"] != value["install_journal"] and
          type(value["completed"]) is int and value["completed"] == len(PLAN_STAGES) and
          value["original_journal_unchanged"] is True)) and
         all(type(value[k]) is str and re.fullmatch(r"[a-f0-9]{64}",value[k]) for k in hashes) and
         len({value[k] for k in ("install_approval","proposal","reverse_plan")}) == 3 and
         value["current_device"] != value["target_device"] and
         all(type(value[k]) is str and str(uuid.UUID(value[k])) == value[k]
             for k in ("previous_boot","current_boot")) and
         value["previous_boot"] != value["current_boot"] and
         type(value["current_gid"]) is int and 201 <= value["current_gid"] <= 999 and
         type(value["target_gid"]) is int and 0 <= value["target_gid"] < 4294967295 and
         value["target_gid"] != value["current_gid"] and
         type(value["current_mode"]) is int and value["current_mode"] == 0o660 and
         type(value["target_mode"]) is int and value["target_mode"] in (0o600,0o660) and
         value["rollback_order"] == list(reversed(PLAN_STAGES)) and
         value["operator_exclusion_required"] is True and
         all(value[k] is False for k in false_flags), "candidate_reboot_review_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,
            "recovery_prepared_review" if prepared else "reboot_review":value}


def recovery_prepared_review(fd, expected, nonce, runner=subprocess.run):
    return reboot_review(fd, expected, nonce, runner, prepared=True)


def recovery_prepare(fd, expected, nonce, maintenance, install_approval, install_journal,
                     target, proposal, confirmation, maintenance_confirmation, runner=subprocess.run):
    need(all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) for x in
             (nonce,maintenance,install_approval,install_journal,target,proposal)) and
         proposal != install_approval and confirmation == RECOVERY_PREPARE_CONFIRM and
         maintenance_confirmation == MAINTENANCE_CONFIRM, "candidate_recovery_prepare_confirmation")
    fresh = reboot_review(fd,expected,nonce,runner)["reboot_review"]
    keys = ("maintenance","install_approval","install_journal","target_review","proposal")
    need(tuple(fresh[k] for k in keys) == (maintenance,install_approval,install_journal,target,proposal),
         "candidate_recovery_prepare_review_changed")
    request = dict(zip(keys,(maintenance,install_approval,install_journal,target,proposal)))
    request.update(version=1,nonce=nonce,confirmation=confirmation,
                   maintenance_confirmation=maintenance_confirmation)
    value = invoke_verified(fd,expected,nonce,"--experimental-recovery-prepare-json",request,900,runner)
    false_flags = ("changes_applied","rollback_supported","future_device_dac_verified",
                   "kernel_exclusion_proven","production_ready","automatic_retry")
    need(type(value) is dict and set(value) == set(keys) | set(false_flags) |
         {"version","nonce","state","reverse_plan","current_boot","recovery_journal","completed",
          "original_journal_unchanged","journal_written"} and
         type(value["version"]) is int and value["version"] == 1 and value["nonce"] == nonce and
         value["state"] == "recovery_prepared" and
         all(value[k] == fresh[k] for k in (*keys,"reverse_plan","current_boot")) and
         type(value["recovery_journal"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["recovery_journal"]) and
         value["recovery_journal"] != install_journal and
         type(value["completed"]) is int and value["completed"] == len(PLAN_STAGES) and
         value["original_journal_unchanged"] is True and value["journal_written"] is True and
         all(value[k] is False for k in false_flags), "candidate_recovery_prepare_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,"recovery_prepare":value}


def recovery_execute(fd, expected, nonce, maintenance, install_approval, install_journal,
                     target, proposal, initial_journal, confirmation,
                     maintenance_confirmation, runner=subprocess.run):
    need(all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}", x) for x in
             (nonce, maintenance, install_approval, install_journal, target, proposal, initial_journal)) and
         proposal != install_approval and initial_journal != install_journal and
         confirmation == RECOVERY_EXECUTE_CONFIRM and
         maintenance_confirmation == MAINTENANCE_CONFIRM, "candidate_recovery_execute_confirmation")
    fresh = recovery_prepared_review(fd, expected, nonce, runner)["recovery_prepared_review"]
    keys = ("maintenance","install_approval","install_journal","target_review","proposal")
    need(tuple(fresh[k] for k in keys) == (maintenance,install_approval,install_journal,target,proposal) and
         fresh["recovery_journal"] == initial_journal, "candidate_recovery_execute_review_changed")
    request = dict(zip(keys,(maintenance,install_approval,install_journal,target,proposal)))
    request.update(version=1,nonce=nonce,confirmation=confirmation,
                   initial_recovery_journal=initial_journal,
                   maintenance_confirmation=maintenance_confirmation)
    value = invoke_verified(fd,expected,nonce,"--experimental-recovery-execute-json",request,1800,runner)
    false_flags = ("future_device_dac_verified","kernel_exclusion_proven","production_ready",
                   "cloud_delivery_verified","physical_tpm_verified","automatic_retry")
    need(type(value) is dict and set(value) == set(keys) | set(false_flags) |
         {"version","nonce","state","reverse_plan","current_boot","initial_recovery_journal",
          "recovery_journal","completed","original_journal_unchanged","journal_written","changes_applied"} and
         type(value["version"]) is int and value["version"] == 1 and value["nonce"] == nonce and
         value["state"] == "recovery_rolled_back" and
         all(value[k] == fresh[k] for k in (*keys,"reverse_plan","current_boot")) and
         value["initial_recovery_journal"] == initial_journal and
         type(value["recovery_journal"]) is str and re.fullmatch(r"[a-f0-9]{64}",value["recovery_journal"]) and
         value["recovery_journal"] not in (initial_journal,install_journal) and
         type(value["completed"]) is int and value["completed"] == 0 and
         all(value[k] is True for k in ("original_journal_unchanged","journal_written","changes_applied")) and
         all(value[k] is False for k in false_flags), "candidate_recovery_execute_receipt")
    return {"schema":1,"nonce":nonce,"manifest_sha256":expected,"recovery_execute":value}


@contextmanager
def trusted_root():
    need(os.geteuid()==os.getegid()==0,"candidate_package_root_required")
    fd = os.open("/",DIR_FLAGS)
    try:
        directory(fd,0,0,exact=False)
        for part in ROOT.parts[1:]:
            child = os.open(part,DIR_FLAGS,dir_fd=fd)
            os.close(fd)
            fd = child
            directory(fd,0,0,exact=False)
        yield fd
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description="Read-only experimental package verification")
    parser.add_argument("--expected-manifest-sha",required=True)
    parser.add_argument("--nonce")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--stage-embedded-candidate", action="store_true")
    modes.add_argument("--stage-update-candidate", action="store_true")
    modes.add_argument("--review-update-candidate", action="store_true")
    modes.add_argument("--review-runtime-migration", action="store_true")
    modes.add_argument("--archive-runtime-history", action="store_true")
    modes.add_argument("--review-restored-baseline", action="store_true")
    modes.add_argument("--retire-runtime-history", action="store_true")
    modes.add_argument("--review-cold-activation", action="store_true")
    modes.add_argument("--activate-cold-package", action="store_true")
    modes.add_argument("--review-cold-restore", action="store_true")
    modes.add_argument("--restore-cold-package", action="store_true")
    modes.add_argument("--prepare-cold-install", action="store_true")
    modes.add_argument("--apply-cold-install", action="store_true")
    modes.add_argument("--prepare-cold-reinstall", action="store_true")
    modes.add_argument("--apply-cold-reinstall", action="store_true")
    parser.add_argument("--newer-history-sha")
    parser.add_argument("--reverse-migration", action="store_true")
    parser.add_argument("--historical-identity-sha")
    parser.add_argument("--retired-history-sha")
    parser.add_argument("--cold-review-sha")
    parser.add_argument("--baseline-review-sha")
    parser.add_argument("--retirement-exclusion")
    parser.add_argument("--migration-plan-sha")
    modes.add_argument("--switch-update-candidate", action="store_true")
    modes.add_argument("--review-restore-candidate", action="store_true")
    modes.add_argument("--restore-update-candidate", action="store_true")
    parser.add_argument("--update-review-sha")
    parser.add_argument("--package-exclusion")
    parser.add_argument("--previous-manifest-sha")
    modes.add_argument("--review-managed-candidate", action="store_true")
    modes.add_argument("--inspect-prepared-candidate", action="store_true")
    modes.add_argument("--review-account-ids", action="store_true")
    modes.add_argument("--prepare-managed-candidate", action="store_true")
    modes.add_argument("--apply-managed-candidate", action="store_true")
    modes.add_argument("--inspect-installed-candidate", action="store_true")
    modes.add_argument("--review-interrupted-candidate", action="store_true")
    modes.add_argument("--review-interrupted-new-boot", action="store_true")
    modes.add_argument("--review-interrupted-new-boot-target", action="store_true")
    modes.add_argument("--prepare-interrupted-new-boot-recovery", action="store_true")
    modes.add_argument("--review-prepared-interrupted-recovery", action="store_true")
    modes.add_argument("--discover-interrupted-recovery", action="store_true")
    modes.add_argument("--execute-prepared-interrupted-recovery", action="store_true")
    modes.add_argument("--review-interrupted-recovery-progress", action="store_true")
    modes.add_argument("--resume-interrupted-recovery", action="store_true")
    parser.add_argument("--interrupted-progress-review-sha")
    parser.add_argument("--interrupted-prepared-review-sha")
    parser.add_argument("--interrupted-proposal-sha")
    parser.add_argument("--interrupted-journal-sha")
    parser.add_argument("--interrupted-target-review-sha")
    modes.add_argument("--rollback-interrupted-candidate", action="store_true")
    parser.add_argument("--interrupted-review-sha")
    modes.add_argument("--review-reboot-candidate", action="store_true")
    modes.add_argument("--prepare-reboot-candidate", action="store_true")
    modes.add_argument("--execute-reboot-candidate", action="store_true")
    modes.add_argument("--review-prepared-recovery", action="store_true")
    modes.add_argument("--rollback-managed-candidate", action="store_true")
    parser.add_argument("--confirm")
    parser.add_argument("--maintenance-sha")
    parser.add_argument("--maintenance-confirmation")
    parser.add_argument("--selected-id",type=int)
    parser.add_argument("--approval-sha")
    parser.add_argument("--journal-sha")
    parser.add_argument("--target-sha")
    parser.add_argument("--proposal-sha")
    parser.add_argument("--initial-recovery-sha")
    args = parser.parse_args()
    try:
        need(args.nonce is None or re.fullmatch(r"[a-f0-9]{64}",args.nonce),
             "candidate_package_nonce")
        switching = args.switch_update_candidate or args.restore_update_candidate
        reviewing = args.review_update_candidate or args.review_restore_candidate
        reverse = args.review_restore_candidate or args.restore_update_candidate
        need(switching or (args.update_review_sha is None and args.package_exclusion is None),
             "candidate_package_unexpected_switch_fields")
        cold_restoring = args.review_cold_restore or args.restore_cold_package
        cold = args.review_cold_activation or args.activate_cold_package or cold_restoring
        reinstalling = args.prepare_cold_reinstall or args.apply_cold_reinstall
        cold_installing = args.prepare_cold_install or args.apply_cold_install or reinstalling
        need(reinstalling or args.newer_history_sha is None, "candidate_cold_reinstall_unexpected_history")
        need(args.newer_history_sha is None or sha_value(args.newer_history_sha), "candidate_cold_reinstall_history_digest")
        need(cold_installing or args.historical_identity_sha is None, "candidate_cold_unexpected_identity")
        reverse_migration = args.reverse_migration
        need(not reverse_migration or ((args.review_runtime_migration or args.archive_runtime_history or
             args.review_restored_baseline or args.retire_runtime_history) and sha_value(args.retired_history_sha)),
             "candidate_reverse_migration_scope")
        need(cold or cold_installing or reverse_migration or args.retired_history_sha is None, "candidate_cold_unexpected_history")
        need(args.activate_cold_package or args.restore_cold_package or args.cold_review_sha is None, "candidate_cold_unexpected_review")
        need(args.resume_interrupted_recovery or args.interrupted_progress_review_sha is None,
             "candidate_interrupted_unexpected_progress_review")
        need(args.execute_prepared_interrupted_recovery or args.interrupted_prepared_review_sha is None,
             "candidate_interrupted_unexpected_execution_review")
        need(args.review_prepared_interrupted_recovery or args.execute_prepared_interrupted_recovery or args.resume_interrupted_recovery or
             (args.interrupted_proposal_sha is None and args.interrupted_journal_sha is None),
             "candidate_interrupted_unexpected_prepared_fields")
        need(args.prepare_interrupted_new_boot_recovery or args.interrupted_target_review_sha is None,
             "candidate_interrupted_unexpected_target_review")
        need(args.rollback_interrupted_candidate or args.review_interrupted_new_boot_target or args.prepare_interrupted_new_boot_recovery or args.interrupted_review_sha is None,
             "candidate_interrupted_unexpected_review")
        need(args.retire_runtime_history or cold or cold_installing or args.rollback_interrupted_candidate or args.prepare_interrupted_new_boot_recovery or args.execute_prepared_interrupted_recovery or args.resume_interrupted_recovery or args.retirement_exclusion is None,
             "candidate_retirement_unexpected_exclusion")
        need(args.retire_runtime_history or cold or args.baseline_review_sha is None,
             "candidate_retirement_unexpected_fields")
        need(args.archive_runtime_history or args.review_restored_baseline or args.retire_runtime_history or cold or args.migration_plan_sha is None,
             "candidate_archive_unexpected_plan")
        need(args.stage_update_candidate or reviewing or switching or args.review_runtime_migration or args.archive_runtime_history or args.review_restored_baseline or args.retire_runtime_history or cold or cold_installing or args.previous_manifest_sha is None,
             "candidate_package_unexpected_previous_digest")
        if not (args.resume_interrupted_recovery or args.execute_prepared_interrupted_recovery or args.rollback_interrupted_candidate or cold_installing or args.prepare_managed_candidate or args.apply_managed_candidate or args.rollback_managed_candidate or args.prepare_reboot_candidate or args.execute_reboot_candidate):
            need(args.maintenance_sha is None and args.maintenance_confirmation is None,
                 "candidate_package_unexpected_maintenance_fields")
        need(args.prepare_managed_candidate or args.prepare_cold_install or args.prepare_cold_reinstall or args.selected_id is None,
             "candidate_package_unexpected_selected_id")
        need(args.apply_cold_install or args.apply_cold_reinstall or args.apply_managed_candidate or args.rollback_managed_candidate or args.prepare_reboot_candidate or args.execute_reboot_candidate or args.approval_sha is None,
             "candidate_package_unexpected_approval")
        need(args.rollback_managed_candidate or args.prepare_reboot_candidate or args.execute_reboot_candidate or args.journal_sha is None,
             "candidate_package_unexpected_journal")
        need(args.prepare_reboot_candidate or args.execute_reboot_candidate or
             (args.target_sha is None and args.proposal_sha is None),
             "candidate_package_unexpected_recovery_fields")
        need(args.execute_reboot_candidate or args.initial_recovery_sha is None,
             "candidate_package_unexpected_initial_recovery")
        if cold_installing:
            need(all(sha_value(x) for x in (args.nonce, args.previous_manifest_sha, args.expected_manifest_sha,
                 args.retired_history_sha, args.historical_identity_sha, args.maintenance_sha)) and
                 args.previous_manifest_sha != args.expected_manifest_sha and
                 args.maintenance_confirmation == MAINTENANCE_CONFIRM and args.retirement_exclusion == RETIRE_EXCLUSION and
                 (((args.prepare_cold_install and args.confirm == COLD_PREPARE_CONFIRM) or
                   (args.prepare_cold_reinstall and args.confirm == COLD_REINSTALL_PREPARE)) and
                   type(args.selected_id) is int and 201 <= args.selected_id <= 999 or
                  ((args.apply_cold_install and args.confirm == COLD_APPLY_CONFIRM) or
                   (args.apply_cold_reinstall and args.confirm == COLD_REINSTALL_APPLY)) and sha_value(args.approval_sha)),
                 "candidate_cold_install_confirmation")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                result = cold_install(fd,args.previous_manifest_sha,args.expected_manifest_sha,hfd,args.nonce,
                    args.retired_history_sha,args.historical_identity_sha,args.maintenance_sha,args.confirm,
                    args.maintenance_confirmation,args.retirement_exclusion,selected=args.selected_id,
                    approval=args.approval_sha,parent_check=check,history_check=hcheck,
                    restoring=reinstalling,newer_history_sha=args.newer_history_sha)
        elif args.review_interrupted_recovery_progress or args.resume_interrupted_recovery:
            need(args.maintenance_sha is None and all(sha_value(x) for x in (args.nonce,args.expected_manifest_sha)) and
                 ((args.resume_interrupted_recovery and all(sha_value(x) for x in
                      (args.interrupted_proposal_sha,args.interrupted_journal_sha,args.interrupted_progress_review_sha)) and
                   args.confirm == INTERRUPTED_PROGRESS_RESUME and args.maintenance_confirmation == MAINTENANCE_CONFIRM and
                   args.retirement_exclusion == RETIRE_EXCLUSION) or
                  (args.review_interrupted_recovery_progress and args.confirm is None)),
                 "candidate_interrupted_progress_confirmation")
            with staging_parent(create=False) as (parent,check), history_parent() as (hfd,hcheck):
                fcntl.flock(parent,fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    check()
                    fd = os.open(ROOT.name,DIR_FLAGS,dir_fd=parent)
                    try:
                        result = progress_interrupted_recovery(fd,args.expected_manifest_sha,hfd,parent,args.nonce,
                            args.interrupted_proposal_sha,args.interrupted_journal_sha,args.interrupted_progress_review_sha,
                            args.confirm,args.maintenance_confirmation,args.retirement_exclusion,
                            parent_check=check,history_check=hcheck)
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent,fcntl.LOCK_UN)
        elif args.execute_prepared_interrupted_recovery:
            need(args.maintenance_sha is None and all(sha_value(x) for x in (args.nonce,args.expected_manifest_sha,
                 args.interrupted_proposal_sha,args.interrupted_journal_sha,args.interrupted_prepared_review_sha)) and
                 args.confirm == INTERRUPTED_RECOVERY_EXECUTE and args.maintenance_confirmation == MAINTENANCE_CONFIRM and
                 args.retirement_exclusion == RETIRE_EXCLUSION,"candidate_interrupted_execute_confirmation")
            with staging_parent(create=False) as (parent,check), history_parent() as (hfd,hcheck):
                fcntl.flock(parent,fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    check()
                    fd = os.open(ROOT.name,DIR_FLAGS,dir_fd=parent)
                    try:
                        result = execute_prepared_interrupted_recovery(fd,args.expected_manifest_sha,hfd,parent,args.nonce,
                            args.interrupted_proposal_sha,args.interrupted_journal_sha,args.interrupted_prepared_review_sha,
                            args.confirm,args.maintenance_confirmation,args.retirement_exclusion,
                            parent_check=check,history_check=hcheck)
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent,fcntl.LOCK_UN)
        elif args.discover_interrupted_recovery:
            need(args.confirm is None and all(sha_value(x) for x in (args.nonce,args.expected_manifest_sha)),
                 "candidate_interrupted_discovery_required")
            with staging_parent(create=False) as (parent,check), history_parent() as (hfd,hcheck):
                fcntl.flock(parent,fcntl.LOCK_SH | fcntl.LOCK_NB)
                try:
                    check()
                    fd = os.open(ROOT.name,DIR_FLAGS,dir_fd=parent)
                    try:
                        def package_check():
                            check()
                            need(stamp(os.stat(ROOT.name,dir_fd=parent,follow_symlinks=False)) == stamp(os.fstat(fd)),
                                 "candidate_interrupted_recovery_package_changed")
                        result = discover_interrupted_recovery(fd,args.expected_manifest_sha,hfd,args.nonce,
                            parent_check=package_check,history_check=hcheck)
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent,fcntl.LOCK_UN)
        elif args.review_prepared_interrupted_recovery:
            need(args.confirm is None and all(sha_value(x) for x in (args.nonce,args.expected_manifest_sha,
                 args.interrupted_proposal_sha,args.interrupted_journal_sha)),
                 "candidate_interrupted_prepared_review_required")
            with staging_parent(create=False) as (parent,check), history_parent() as (hfd,hcheck):
                fcntl.flock(parent,fcntl.LOCK_SH | fcntl.LOCK_NB)
                try:
                    check()
                    fd = os.open(ROOT.name,DIR_FLAGS,dir_fd=parent)
                    try:
                        def package_check():
                            check()
                            need(stamp(os.stat(ROOT.name,dir_fd=parent,follow_symlinks=False)) == stamp(os.fstat(fd)),
                                 "candidate_interrupted_recovery_package_changed")
                        result = review_prepared_interrupted_recovery(fd,args.expected_manifest_sha,hfd,args.nonce,
                            args.interrupted_proposal_sha,args.interrupted_journal_sha,
                            parent_check=package_check,history_check=hcheck)
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent,fcntl.LOCK_UN)
        elif args.prepare_interrupted_new_boot_recovery:
            need(all(sha_value(x) for x in (args.nonce,args.expected_manifest_sha,args.interrupted_review_sha,
                 args.interrupted_target_review_sha)) and args.confirm == INTERRUPTED_RECOVERY_PREPARE and
                 args.retirement_exclusion == RETIRE_EXCLUSION,
                 "candidate_interrupted_recovery_confirmation")
            with staging_parent(create=False) as (parent,check), history_parent() as (hfd,hcheck):
                fcntl.flock(parent,fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    check()
                    fd = os.open(ROOT.name,DIR_FLAGS,dir_fd=parent)
                    try:
                        def package_check():
                            check()
                            need(stamp(os.stat(ROOT.name,dir_fd=parent,follow_symlinks=False)) == stamp(os.fstat(fd)),
                                 "candidate_interrupted_recovery_package_changed")
                        result = prepare_interrupted_recovery(fd,args.expected_manifest_sha,hfd,args.nonce,
                            args.interrupted_review_sha,args.interrupted_target_review_sha,args.confirm,
                            args.retirement_exclusion,parent_check=package_check,history_check=hcheck)
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent,fcntl.LOCK_UN)
        elif args.rollback_interrupted_candidate:
            need(args.maintenance_sha is None and all(sha_value(x) for x in (args.nonce,
                 args.expected_manifest_sha,args.interrupted_review_sha)) and
                 args.confirm == INTERRUPTED_ROLLBACK_CONFIRM and args.retirement_exclusion == RETIRE_EXCLUSION and
                 args.maintenance_confirmation == MAINTENANCE_CONFIRM,
                 "candidate_interrupted_rollback_confirmation")
            with staging_parent(create=False) as (parent, check), history_parent() as (hfd,hcheck):
                fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    check()
                    hcheck()
                    require_no_interrupted_recovery(hfd)
                    fd = os.open(ROOT.name, DIR_FLAGS, dir_fd=parent)
                    try:
                        result = rollback_interrupted(fd,args.expected_manifest_sha,args.nonce,
                            args.interrupted_review_sha,args.confirm,args.retirement_exclusion,args.maintenance_confirmation)
                        check()
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent, fcntl.LOCK_UN)
        elif args.review_interrupted_candidate or args.review_interrupted_new_boot or args.review_interrupted_new_boot_target:
            need(args.confirm is None and sha_value(args.nonce) and
                 (not args.review_interrupted_new_boot_target or sha_value(args.interrupted_review_sha)),
                 "candidate_interrupted_review_scope")
            with staging_parent(create=False) as (parent, check):
                fcntl.flock(parent, fcntl.LOCK_SH | fcntl.LOCK_NB)
                try:
                    check()
                    fd = os.open(ROOT.name, DIR_FLAGS, dir_fd=parent)
                    try:
                        if args.review_interrupted_new_boot_target:
                            result = interrupted_new_boot_review(fd,args.expected_manifest_sha,args.nonce,
                                                                approved=args.interrupted_review_sha)
                        else:
                            method = interrupted_new_boot_review if args.review_interrupted_new_boot else interrupted_review
                            result = method(fd,args.expected_manifest_sha,args.nonce)
                        check()
                    finally:
                        os.close(fd)
                finally:
                    fcntl.flock(parent, fcntl.LOCK_UN)
        elif args.execute_reboot_candidate:
            need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
                 sys.dont_write_bytecode and args.nonce is not None,
                 "candidate_recovery_execute_root_required")
            with trusted_root() as fd:
                result = recovery_execute(fd,args.expected_manifest_sha,args.nonce,
                    args.maintenance_sha,args.approval_sha,args.journal_sha,args.target_sha,
                    args.proposal_sha,args.initial_recovery_sha,args.confirm,args.maintenance_confirmation)
        elif args.prepare_reboot_candidate:
            need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
                 sys.dont_write_bytecode and args.nonce is not None,
                 "candidate_recovery_prepare_root_required")
            with trusted_root() as fd:
                result = recovery_prepare(fd,args.expected_manifest_sha,args.nonce,
                    args.maintenance_sha,args.approval_sha,args.journal_sha,args.target_sha,
                    args.proposal_sha,args.confirm,args.maintenance_confirmation)
        elif args.rollback_managed_candidate:
            need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
                 sys.dont_write_bytecode and args.nonce is not None,
                 "candidate_rollback_root_required")
            with trusted_root() as fd:
                result = rollback_managed(fd,args.expected_manifest_sha,args.nonce,
                    args.maintenance_sha,args.approval_sha,args.journal_sha,args.confirm,args.maintenance_confirmation)
        elif args.apply_managed_candidate:
            need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
                 sys.dont_write_bytecode and args.nonce is not None,
                 "candidate_apply_root_required")
            with trusted_root() as fd:
                result = apply_managed(fd,args.expected_manifest_sha,args.nonce,
                    args.maintenance_sha,args.approval_sha,args.confirm,args.maintenance_confirmation)
        elif args.prepare_managed_candidate:
            need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
                 sys.dont_write_bytecode and args.nonce is not None,
                 "candidate_prepare_root_required")
            with trusted_root() as fd:
                result = prepare_managed(fd,args.expected_manifest_sha,args.nonce,
                    args.maintenance_sha,args.selected_id,args.confirm,args.maintenance_confirmation)
        elif switching:
            need(args.nonce is not None and sha_value(args.previous_manifest_sha) and
                 sha_value(args.expected_manifest_sha) and args.previous_manifest_sha != args.expected_manifest_sha and
                 sha_value(args.update_review_sha) and
                 args.confirm == (SWITCH_BACK_CONFIRM if reverse else SWITCH_CONFIRM) and
                 args.package_exclusion == PACKAGE_EXCLUSION,
                 "candidate_update_switch_confirmation")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                result = switch_update(fd, args.previous_manifest_sha, args.expected_manifest_sha,
                    hfd, args.update_review_sha, args.confirm, args.package_exclusion,
                    parent_check=check, history_check=hcheck, reverse=reverse)
        elif cold_restoring:
            need(all(sha_value(x) for x in (args.nonce,args.previous_manifest_sha,args.expected_manifest_sha,
                 args.retired_history_sha,args.migration_plan_sha,args.baseline_review_sha)) and
                 args.previous_manifest_sha != args.expected_manifest_sha and
                 ((args.review_cold_restore and args.confirm is None and args.retirement_exclusion is None) or
                  (args.restore_cold_package and sha_value(args.cold_review_sha) and
                   args.confirm == COLD_RESTORE_CONFIRM and args.retirement_exclusion == RETIRE_EXCLUSION)),
                 "candidate_cold_restore_confirmation")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                params = (fd,args.previous_manifest_sha,args.expected_manifest_sha,hfd,args.nonce,
                          args.retired_history_sha,args.migration_plan_sha,args.baseline_review_sha)
                if args.restore_cold_package:
                    result = restore_cold_package(*params,args.cold_review_sha,args.confirm,args.retirement_exclusion,
                        parent_check=check,history_check=hcheck)
                else:
                    result = review_cold_restore(*params,parent_check=check,history_check=hcheck)
        elif cold:
            need(all(sha_value(x) for x in (args.nonce,args.previous_manifest_sha,args.expected_manifest_sha,
                 args.retired_history_sha,args.migration_plan_sha,args.baseline_review_sha)) and
                 args.previous_manifest_sha != args.expected_manifest_sha and
                 ((args.review_cold_activation and args.confirm is None and args.retirement_exclusion is None) or
                  (args.activate_cold_package and sha_value(args.cold_review_sha) and
                   args.confirm == COLD_ACTIVATE_CONFIRM and args.retirement_exclusion == RETIRE_EXCLUSION)),
                 "candidate_cold_activation_confirmation")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                params = (fd,args.previous_manifest_sha,args.expected_manifest_sha,hfd,args.nonce,
                          args.retired_history_sha,args.migration_plan_sha,args.baseline_review_sha)
                if args.activate_cold_package:
                    result = activate_cold_package(*params,args.cold_review_sha,args.confirm,args.retirement_exclusion,
                        parent_check=check,history_check=hcheck)
                else:
                    result = review_cold_activation(*params,parent_check=check,history_check=hcheck)
        elif args.retire_runtime_history:
            need(all(sha_value(x) for x in (args.nonce, args.previous_manifest_sha,
                     args.expected_manifest_sha, args.migration_plan_sha, args.baseline_review_sha)) and
                 args.previous_manifest_sha != args.expected_manifest_sha and
                 args.confirm == RETIRE_CONFIRM and args.retirement_exclusion == RETIRE_EXCLUSION,
                 "candidate_retirement_confirmation")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                active, target = ((args.expected_manifest_sha, args.previous_manifest_sha) if reverse_migration else
                                  (args.previous_manifest_sha, args.expected_manifest_sha))
                result = retire_terminal_history(fd, active, target,
                    hfd, args.nonce, args.migration_plan_sha, args.baseline_review_sha,
                    args.confirm, args.retirement_exclusion, parent_check=check, history_check=hcheck,
                    reverse_origin_sha=args.retired_history_sha if reverse_migration else None)
        elif args.review_restored_baseline:
            need(args.confirm is None and args.nonce is not None and
                 sha_value(args.previous_manifest_sha) and sha_value(args.expected_manifest_sha) and
                 args.previous_manifest_sha != args.expected_manifest_sha and
                 sha_value(args.migration_plan_sha), "candidate_retirement_plan_required")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                active, target = ((args.expected_manifest_sha, args.previous_manifest_sha) if reverse_migration else
                                  (args.previous_manifest_sha, args.expected_manifest_sha))
                result = review_restored_baseline(fd, active, target, hfd, args.nonce, args.migration_plan_sha,
                    parent_check=check, history_check=hcheck,
                    reverse_origin_sha=args.retired_history_sha if reverse_migration else None)
        elif args.archive_runtime_history:
            need(args.nonce is not None and sha_value(args.previous_manifest_sha) and
                 sha_value(args.expected_manifest_sha) and
                 args.previous_manifest_sha != args.expected_manifest_sha and
                 sha_value(args.migration_plan_sha) and args.confirm == ARCHIVE_CONFIRM,
                 "candidate_archive_confirmation")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                active, target = ((args.expected_manifest_sha, args.previous_manifest_sha) if reverse_migration else
                                  (args.previous_manifest_sha, args.expected_manifest_sha))
                result = archive_terminal_history(fd, active, target, hfd, args.migration_plan_sha, args.confirm,
                    parent_check=check, history_check=hcheck,
                    reverse_origin_sha=args.retired_history_sha if reverse_migration else None)
        elif args.review_runtime_migration:
            need(args.confirm is None and args.nonce is not None and
                 sha_value(args.previous_manifest_sha) and sha_value(args.expected_manifest_sha) and
                 args.previous_manifest_sha != args.expected_manifest_sha,
                 "candidate_migration_review_scope")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                active, target = ((args.expected_manifest_sha, args.previous_manifest_sha) if reverse_migration else
                                  (args.previous_manifest_sha, args.expected_manifest_sha))
                result = review_migration(fd, active, target,
                                          hfd, parent_check=check, history_check=hcheck,
                    reverse_origin_sha=args.retired_history_sha if reverse_migration else None)
        elif reviewing:
            need(args.confirm is None and args.nonce is not None and
                 sha_value(args.previous_manifest_sha) and sha_value(args.expected_manifest_sha) and
                 args.previous_manifest_sha != args.expected_manifest_sha,
                 "candidate_update_review_scope")
            with staging_parent(create=False) as (fd, check), history_parent() as (hfd, hcheck):
                result = review_update(fd, args.previous_manifest_sha, args.expected_manifest_sha,
                                       hfd, parent_check=check, history_check=hcheck, reverse=reverse)
        elif args.stage_embedded_candidate or args.stage_update_candidate:
            need(args.confirm == (UPDATE_CONFIRM if args.stage_update_candidate else STAGE_CONFIRM)
                 and args.nonce is not None and
                 (not args.stage_update_candidate or
                  (args.previous_manifest_sha is not None and
                   re.fullmatch(r"[a-f0-9]{64}", args.previous_manifest_sha) and
                   args.previous_manifest_sha != args.expected_manifest_sha)),
                 "candidate_stage_confirmation_required")
            data = decoded_payload(globals().get("EMBEDDED_PAYLOAD"),
                                   args.expected_manifest_sha)
            with staging_parent(create=not args.stage_update_candidate) as (fd, check):
                result = stage(fd, data, args.expected_manifest_sha, parent_check=check,
                               previous=args.previous_manifest_sha)
        else:
            need(args.confirm is None, "candidate_package_unexpected_confirmation")
            with trusted_root() as fd:
                if (args.review_managed_candidate or args.inspect_prepared_candidate or
                        args.review_account_ids or args.inspect_installed_candidate or args.review_reboot_candidate or
                        args.review_prepared_recovery):
                    need(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and
                         sys.dont_write_bytecode and args.nonce is not None,
                         "candidate_review_root_required")
                    method = (recovery_prepared_review if args.review_prepared_recovery else
                              reboot_review if args.review_reboot_candidate else
                              account_ids_review if args.review_account_ids else
                              installed_review if args.inspect_installed_candidate else
                              prepared_review if args.inspect_prepared_candidate else managed_review)
                    result = method(fd,args.expected_manifest_sha,args.nonce)
                else:
                    result = verify(fd,args.expected_manifest_sha)
        if args.nonce is not None:
            result["nonce"] = args.nonce
        print(canonical(result).decode("ascii"))
        return 0
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,OverflowError,RecursionError,binascii.Error,subprocess.SubprocessError):
        sys.stderr.write("candidate_package_unverified_or_operation_outcome_unknown\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
