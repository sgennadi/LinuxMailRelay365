"""Read-only review of an installed primary TPM broker after a Linux reboot.

The original transaction is deliberately boot-bound. Do not change its
review, baseline device inode or approval; it cannot authorize a rollback
on a different boot. Require all persistent stages, the same reviewed
identity and TPM resource-manager sysfs location, current device DAC/label
and an independently verified current-boot systemd readiness receipt.
That receipt proves a usable signing key matching the reviewed certificate,
not a hardware serial number or physical TPM attestation.

No CLI, service start, rebind, journal write, device mutation, cloud call or
Postfix changes. Stopped/empty Postfix and exclusive maintenance are still
required for this candidate. Linux/Python 3.6+, Rocky 10.3 native backend.
"""
import os
import re
import uuid

import m365_tpm_broker_coordinator as C

T = C.tx
D = C.device
A = C.activation
Refused = T.Refused
need = T.need


def boot_id(value):
    try:
        need(type(value) is str and str(uuid.UUID(value)) == value,
             "broker_reboot_boot_unverified")
    except (ValueError, TypeError, AttributeError):
        raise Refused("broker_reboot_boot_unverified") from None
    return value


def device_after_reboot(spec, current, boot):
    D.validate(spec)
    D.validate_evidence(current)
    need(boot_id(boot) != spec.baseline.boot and current.boot == boot and
         current.sysfs == spec.baseline.sysfs and
         current.label == spec.baseline.label and current.uid == 0 and
         current.gid == spec.signer_gid and current.mode == 0o660,
         "broker_reboot_device_changed")
    # fsdev, inode and major/minor may be reassigned across a reboot.
    # The native observation separately pins /dev/tpmrm0 and verifies
    # TPM2 resource-manager sysfs identity and absence of unexpected ACL.
    return current


def invocation_id(value):
    need(type(value) is str and re.fullmatch(r"[a-f0-9]{32}", value) and
         value != "0" * 32, "broker_reboot_invocation_unverified")
    return value


def assess(journal, approved, coordinator, guard, boot, observe_device, invocation):
    """Pure review around independently observed native callbacks.

    coordinator has the original reviewed specs; never invoke its mutate,
    apply, rollback or global_guard. Its original device probe is not
    applicable to a different boot and must remain strict.
    """
    journal.check()
    need(T.sha(approved) and all(callable(fn) for fn in
         (guard, boot, observe_device, invocation)), "broker_reboot_review_required")
    review, pp = C.read_review(journal)
    state = journal.read()
    plan = coordinator.plan()
    need(coordinator.review == review and
         C.policy.sha_bytes(pp) == coordinator.policy.spec.package_sha and
         T.digest(plan) == approved and plan["preview"] == T.digest(review) and
         state is not None and state["approval"] == approved and
         state["id"] == review["id"] and state["plan"] == plan and
         state["phase"] == "installed" and state["completed"] == len(T.STAGES) and
         state["pending"] is None, "broker_reboot_installed_review_unverified")
    _, _, device_spec, _ = C.decode_review(review)
    need(coordinator.device.spec == device_spec, "broker_reboot_adapter_mismatch")
    current_boot = boot_id(boot())
    need(current_boot != review["boot"], "broker_reboot_new_boot_required")

    def sample():
        guard()
        need(boot_id(boot()) == current_boot, "broker_reboot_boot_changed")
        before = invocation_id(invocation())
        evidence = device_after_reboot(device_spec, observe_device(), current_boot)
        observed = {}
        for stage in plan["stages"]:
            name = stage["name"]
            if name == "device":
                continue
            actual = coordinator.probe(name)
            need(actual == stage["after"], "broker_reboot_persistent_stage_changed")
            observed[name] = actual
        # ActivationStage.probe requires the actual current-boot READY
        # receipt, verified process/credentials/sandbox and enable link.
        need(invocation_id(invocation()) == before and
             observe_device() == evidence and boot_id(boot()) == current_boot,
             "broker_reboot_observation_changed")
        guard()
        return {"invocation": before, "device": evidence._asdict(),
                "persistent_stages": observed}

    first = sample()
    need(sample() == first and journal.read() == state and
         C.read_review(journal) == (review, pp),
         "broker_reboot_review_changed")
    result = {"schema": 1, "install_approval": approved, "id": review["id"],
              "previous_boot": review["boot"], "current_boot": current_boot,
              "identity": review["identity"], "observed": first,
              "state": "installed_observed_after_reboot",
              "rollback_supported": False, "apply_supported": False,
              "cloud_delivery_verified": False, "physical_tpm_verified": False}
    # This digest is evidence only, explicitly NOT an approval to mutate.
    return {"evidence": result, "digest": T.digest(result)}


def native_assess(journal, approved, exclusive, inspector=None):
    """Read-only native adapter assembly, distinct from native_coordinator."""
    journal.check()
    need(os.geteuid() == 0 and journal.owner == 0 and callable(exclusive),
         "broker_reboot_root_guard_required")
    inspector = C.load_preview() if inspector is None else inspector
    review, pp = C.read_review(journal)
    a, p, d, s = C.decode_review(review)
    current = boot_id(inspector.platform())
    need(current != review["boot"], "broker_reboot_new_boot_required")

    def guard():
        exclusive(None, None)
        need(inspector.platform() == current and
             C.identity.read_primary_snapshot().approval_digest() == review["identity"],
             "broker_reboot_boot_or_identity_changed")
        inspector.postfix_evidence()

    def forbidden(*args, **kwargs):
        raise Refused("broker_reboot_read_only")

    def current_invocation():
        status = A.show(A.command, A.KEYS)
        need(A.active(status), "broker_reboot_service_not_active")
        return status["InvocationID"]

    guard()
    # The original plan is reconstructed from exact reviewed package files
    # and original specs, not from a newly guessed device baseline.
    # All mutation callbacks intentionally refuse.
    with C.files.open_candidate_files(C.HERE, review["sources"], review["id"], forbidden) as files:
        coordinator = C.Coordinator(review, files, C.account.AccountStage(a, forbidden),
            C.policy.PolicyStage(p, pp, forbidden), D.DeviceStage(d, forbidden),
            A.ActivationStage(s, forbidden), forbidden, forbidden, forbidden)
        return assess(journal, approved, coordinator, guard, inspector.platform,
                      D.observe_native, current_invocation)
