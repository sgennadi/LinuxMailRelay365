"""Disabled native client-file adapter for the primary Postfix TPM broker.

No CLI, route mutation or service startup. The future cutover coordinator
must journal this stage, hold exclusive stopped/empty Postfix maintenance,
prove the old route on removal and provide verified reviewed package hashes.
Only the separate client directory is owned here; never modify the native
Python executable, signer runtime or existing transport. Linux/Python 3.6+.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import stat

import m365_tpm_broker_files as F
import m365_tpm_broker_policy as P
import m365_tpm_broker_postfix_launcher as L
import m365_tpm_broker_transaction as T

STAGE = "postfix_client"
RUNTIME = L.RUNTIME
TARGET = RUNTIME.name
SOURCES = dict((name, name) for name in L.MODULES)
SOURCES["launcher.py"] = "m365_tpm_broker_postfix_launcher.py"
Refused = T.Refused
need = T.need


def validate_hashes(hashes):
    need(type(hashes) is dict and set(hashes) == set(L.MODULES) and
         all(T.sha(value) for value in hashes.values()),
         "broker_client_hash_inventory_unverified")
    return dict(hashes)


def payload_hashes(payloads):
    need(type(payloads) is dict and set(payloads) == set(L.MODULES) and
         all(type(data) is bytes and 0 < len(data) <= L.MAX_MODULE
             for data in payloads.values()), "broker_client_payload_inventory")
    return dict((name, F.sha_bytes(data)) for name, data in payloads.items())


def reviewed_payloads(package, hashes):
    need(isinstance(package, Path) and package.is_absolute(),
         "broker_client_package_unverified")
    approved = validate_hashes(hashes)
    result = {}
    with F.open_trusted_directory(package) as fd:
        for name, source in SOURCES.items():
            result[name] = F.read_regular(fd, source, 0, 0, 0o644, L.MAX_MODULE)
    need(payload_hashes(result) == approved, "broker_client_package_changed")
    return result


def absent_digest():
    return T.digest({"stage": STAGE, "state": "absent"})


def installed_digest(hashes, owner, group):
    return T.digest({"stage": STAGE, "state": "installed",
                     "directory_mode": 0o755, "file_mode": 0o644,
                     "owner": owner, "group": group,
                     "hashes": validate_hashes(hashes)})


def expected_label(path):
    value = P.label_value(P.run_native("matchpathcon", ["-N", "-n", str(path)]))
    # In particular, the client's standard interpreter must never enter
    # the dedicated signer domain by executing a separately labeled copy.
    need(value.split(":")[2] not in ("unlabeled_t", "default_t", "file_t",
                                    "lmr365_tpm_signer_exec_t"),
         "broker_client_native_label_unverified")
    return value


def label_paths():
    return (RUNTIME,) + tuple(RUNTIME / name for name in L.MODULES)


def check_native_labels():
    P.enforcing()
    with F.open_trusted_directory(RUNTIME) as fd:
        F.directory_id(fd, 0, 0, 0o755)
        need(P.label_value(os.getxattr(fd, "security.selinux")) ==
             expected_label(RUNTIME), "broker_client_directory_label_changed")
        for name in L.MODULES:
            child = os.open(name, F.READ_FLAGS, dir_fd=fd)
            try:
                before = os.fstat(child)
                F.check_regular(before, 0, 0, 0o644, L.MAX_MODULE)
                need(P.label_value(os.getxattr(child, "security.selinux")) ==
                     expected_label(RUNTIME / name) and
                     T.metadata(os.fstat(child)) == T.metadata(before) ==
                     T.metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                     "broker_client_file_label_changed")
            finally:
                os.close(child)
    P.enforcing()


def normalize_native_labels():
    # Called only on a newly published, exact reviewed directory during
    # its pending install. No recursive restorecon or user-selected paths.
    P.enforcing()
    paths = label_paths()
    for path in paths:
        expected_label(path)
    for path in paths:
        P.run_native("restorecon", ["-F", str(path)])
    check_native_labels()


class ClientFiles:
    """Fixed directory adapter; tests may supply disposable parent FDs.

    A leftover transaction-specific scratch directory is ambiguous and is
    never cleaned automatically. Label normalization failures also leave
    a partial state for explicit review, rather than allowing route cutover.
    """
    def __init__(self, parent, payloads, hashes, transaction_id, guard,
                 verify_parent, verify_labels, normalize_labels, owner=0, group=0):
        self.hashes = validate_hashes(hashes)
        need(payload_hashes(payloads) == self.hashes and
             type(transaction_id) is str and T.TXID.fullmatch(transaction_id) and
             all(callable(fn) for fn in (guard, verify_parent, verify_labels,
                                        normalize_labels)),
             "broker_client_backend_unverified")
        self._payloads = dict(payloads)
        self._parent_fd = parent
        self._owner, self._group = owner, group
        self._anchor = F.directory_id(parent, owner, group)
        self.transaction_id = transaction_id
        self._scratch = ".lmr365-postfix-client-" + transaction_id
        self.guard, self.verify_parent = guard, verify_parent
        self.verify_labels, self.normalize_labels = verify_labels, normalize_labels

    def parent(self):
        need(F.directory_id(self._parent_fd, self._owner, self._group) == self._anchor,
             "broker_client_parent_changed")
        self.verify_parent(self._anchor)
        return self._parent_fd

    def stage_plan(self):
        return {"name": STAGE, "before": absent_digest(),
                "after": installed_digest(self.hashes, self._owner, self._group)}

    def read_target(self, fd, name):
        child = os.open(name, F.DIR_FLAGS, dir_fd=fd)
        try:
            anchor = F.directory_id(child, self._owner, self._group, 0o755)
            need(set(os.listdir(child)) == set(L.MODULES), "broker_client_runtime_inventory")
            data = {filename: F.read_regular(child, filename, self._owner,
                                            self._group, 0o644, L.MAX_MODULE)
                    for filename in L.MODULES}
            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need(F.directory_id(child, self._owner, self._group, 0o755) == anchor and
                 (current.st_dev, current.st_ino, current.st_mode, current.st_uid,
                  current.st_gid) == anchor and set(os.listdir(child)) == set(data),
                 "broker_client_runtime_changed")
            return data
        finally:
            os.close(child)

    def probe(self):
        fd = self.parent()
        need(not F.exists(fd, self._scratch), "broker_client_partial_stage_requires_review")
        if not F.exists(fd, TARGET):
            return absent_digest()
        data = self.read_target(fd, TARGET)
        need(payload_hashes(data) == self.hashes, "broker_client_runtime_hash_changed")
        self.verify_labels()
        need(self.parent() == fd and self.read_target(fd, TARGET) == data,
             "broker_client_runtime_changed")
        return installed_digest(self.hashes, self._owner, self._group)

    def mutate(self, direction):
        need(direction in ("install", "rollback"), "broker_client_operation_refused")
        self.guard(STAGE, direction)
        plan = self.stage_plan()
        old, new = ((plan["before"], plan["after"]) if direction == "install"
                    else (plan["after"], plan["before"]))
        need(self.probe() == old, "broker_client_unexpected_state")
        fd = self.parent()
        if direction == "install":
            os.mkdir(self._scratch, 0o700, dir_fd=fd)
            os.fsync(fd)
            child = os.open(self._scratch, F.DIR_FLAGS, dir_fd=fd)
            try:
                os.fchown(child, self._owner, self._group)
                os.fchmod(child, 0o700)
                F.directory_id(child, self._owner, self._group, 0o700)
                for name in sorted(L.MODULES):
                    F.write_regular(child, name, self._payloads[name],
                                    self._owner, self._group, 0o644)
                os.fchmod(child, 0o755)
                os.fsync(child)
            finally:
                os.close(child)
            os.fsync(fd)
            need(self.read_target(fd, self._scratch) == self._payloads,
                 "broker_client_staging_unverified")
            self.guard(STAGE, direction)
            self.parent()
            F.rename_exclusive(fd, self._scratch, TARGET)
            os.fsync(fd)
            need(self.read_target(fd, TARGET) == self._payloads,
                 "broker_client_publication_unverified")
            self.guard(STAGE, direction)
            self.normalize_labels()
        else:
            # Guard must independently prove the old route is restored.
            self.guard(STAGE, direction)
            need(self.probe() == old, "broker_client_unexpected_state")
            F.rename_exclusive(fd, TARGET, self._scratch)
            os.fsync(fd)
            need(self.read_target(fd, self._scratch) == self._payloads,
                 "broker_client_detached_unverified")
            child = os.open(self._scratch, F.DIR_FLAGS, dir_fd=fd)
            try:
                F.directory_id(child, self._owner, self._group, 0o755)
                need(set(os.listdir(child)) == set(L.MODULES),
                     "broker_client_runtime_inventory")
                for name in sorted(L.MODULES):
                    need(F.read_regular(child, name, self._owner, self._group,
                                       0o644, L.MAX_MODULE) == self._payloads[name],
                         "broker_client_remove_changed")
                    os.unlink(name, dir_fd=child)
                    os.fsync(child)
                need(not os.listdir(child), "broker_client_remove_unexpected_entries")
            finally:
                os.close(child)
            os.rmdir(self._scratch, dir_fd=fd)
            os.fsync(fd)
        self.guard(STAGE, direction)
        need(self.probe() == new, "broker_client_mutation_unverified")


@contextmanager
def open_candidate_client(package, approved_hashes, transaction_id, guard):
    """Native adapter only, with independently reviewed caller guard."""
    need(os.geteuid() == 0 and callable(guard), "broker_client_root_guard_required")
    P.enforcing()
    payloads = reviewed_payloads(package, approved_hashes)
    with F.open_trusted_directory(RUNTIME.parent) as parent:
        def verify_parent(anchor):
            with F.open_trusted_directory(RUNTIME.parent) as fd:
                need(F.directory_id(fd, 0, 0) == anchor, "broker_client_parent_replaced")
        yield ClientFiles(parent, payloads, approved_hashes, transaction_id,
                          guard, verify_parent, check_native_labels,
                          normalize_native_labels)
