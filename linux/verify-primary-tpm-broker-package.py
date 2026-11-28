#!/usr/bin/env python3
"""Independent read-only verifier for an explicitly pinned candidate bundle.

The trusted copy of this verifier and expected manifest SHA must come from
outside the untrusted directory (for example a verified Windows build).
A digest delivered together with the archive alone is not publisher trust.
No extraction, imports from the target, repair, mutation or service start.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate")
MANIFEST = "manifest.json"
FILES = (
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
    "systemd/linuxmailrelay365-primary-tpm-broker.service",
    "udev/99-lmr365-primary-tpm-broker.rules",
    "verify-primary-tpm-broker-package.py",
)
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_MANIFEST = 32768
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
    args = parser.parse_args()
    try:
        need(args.nonce is None or re.fullmatch(r"[a-f0-9]{64}",args.nonce),
             "candidate_package_nonce")
        with trusted_root() as fd:
            result = verify(fd,args.expected_manifest_sha)
        if args.nonce is not None:
            result["nonce"] = args.nonce
        print(canonical(result).decode("ascii"))
        return 0
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,OverflowError,RecursionError):
        sys.stderr.write("candidate_package_unverified\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
