"""Separate post-reboot rollback REVIEW for the disabled primary TPM broker.

Do not rewrite the historical install journal, reuse its approval, or
automatically infer that old device permissions are suitable on a new boot.
A caller must independently review the intended baseline DAC and supply a
stable digest of that review. This module only constructs a proposed reverse
stage plan; it does not authorize execution, install anything, stop services,
change udev/TPM permissions, or provide a production CLI.
"""
import m365_tpm_broker_reboot as B

C, T, D = B.C, B.T, B.D
need, Refused = T.need, T.Refused


def original(journal, approved):
    journal.check()
    review, pp = C.read_review(journal)
    state = journal.read()
    need(state is not None, "broker_reboot_rollback_install_missing")
    T.validate_state(state)
    need(T.sha(approved) and state["approval"] == approved and
         state["id"] == review["id"] and
         state["plan"]["preview"] == T.digest(review) and
         state["phase"] == "installed" and
         state["completed"] == len(T.STAGES) and state["pending"] is None,
         "broker_reboot_rollback_install_unverified")
    return review, pp, state


def checked_observation(receipt, review, state, approved):
    need(type(receipt) is dict and set(receipt) == {"evidence", "digest"},
         "broker_reboot_rollback_receipt_schema")
    e = C.checked_keys(receipt["evidence"], (
        "schema", "install_approval", "id", "previous_boot", "current_boot",
        "identity", "observed", "state", "rollback_supported", "apply_supported",
        "cloud_delivery_verified", "physical_tpm_verified"))
    need(type(e["schema"]) is int and e["schema"] == 1 and
         receipt["digest"] == T.digest(e) and
         e["install_approval"] == approved and e["id"] == review["id"] and
         e["previous_boot"] == review["boot"] and e["identity"] == review["identity"] and
         e["state"] == "installed_observed_after_reboot" and
         all(e[k] is False for k in ("rollback_supported", "apply_supported",
             "cloud_delivery_verified", "physical_tpm_verified")),
         "broker_reboot_rollback_receipt_unverified")
    observed = C.checked_keys(e["observed"], ("invocation", "device", "persistent_stages"))
    B.invocation_id(observed["invocation"])
    _, _, spec, _ = C.decode_review(review)
    device = D.Evidence(**C.checked_keys(observed["device"], D.Evidence._fields))
    B.device_after_reboot(spec, device, B.boot_id(e["current_boot"]))
    expected = {s["name"]: s["after"] for s in state["plan"]["stages"]
                if s["name"] != "device"}
    need(observed["persistent_stages"] == expected,
         "broker_reboot_rollback_persistent_stage_mismatch")
    return spec, device


def preview(journal, approved, observe_installed, verify_target):
    """Build a repeatable proposal under the original locked journal.

    observe_installed must supply a fresh B.assess/native_assess receipt each
    time, not a cached report. verify_target must independently review the
    old baseline gid/mode's applicability to the current boot, device,
    accounts and udev configuration, and return a digest of that evidence.
    The callback is a prerequisite, not an implementation of that native
    verification. Neither the digest nor the proposal is mutation approval.
    """
    need(callable(observe_installed) and callable(verify_target),
         "broker_reboot_rollback_review_callbacks_required")
    review, pp, state = original(journal, approved)
    first = C.plain(observe_installed())
    spec, current = checked_observation(first, review, state, approved)
    target = current._replace(gid=spec.baseline.gid, mode=spec.baseline.mode)
    D.validate_evidence(target)
    # A separate device plan pins this boot and this exact node, while
    # preserving the historical ownership/mode as a proposed restore target.
    rebased = D.validate(D.Spec(target, spec.signer_uid, spec.signer_gid))

    def forbidden(*args, **kwargs):
        raise Refused("broker_reboot_rollback_preview_only")

    device_stage = D.DeviceStage(rebased, forbidden, observe=forbidden,
                                 change=forbidden, account=forbidden)
    need(device_stage.after == current, "broker_reboot_rollback_device_unverified")
    old_stages = state["plan"]["stages"]
    old_device = D.DeviceStage(spec, forbidden, observe=forbidden,
                               change=forbidden, account=forbidden)
    index = T.STAGES.index("device")
    need(old_stages[index] == old_device.stage_plan(),
         "broker_reboot_rollback_historical_device_plan_mismatch")
    authority = verify_target(current, target)
    need(T.sha(authority), "broker_reboot_rollback_target_review_required")
    stages = C.plain(old_stages)
    stages[index] = device_stage.stage_plan()
    binding = {
        "schema": 1, "id": review["id"], "install_approval": approved,
        "install_state": T.digest(state), "install_review": T.digest(review),
        "policy_package": C.policy.sha_bytes(pp), "identity": review["identity"],
        "previous_boot": review["boot"], "current_boot": current.boot,
        "readiness_evidence": first["digest"], "invocation": first["evidence"]["observed"]["invocation"],
        "current_device": current._asdict(), "target_device": target._asdict(),
        "target_review": authority,
    }
    plan = T.validate_plan({"preview": T.digest(binding), "stages": stages})
    # Check the entire fresh observation, target authorization evidence and
    # historical bundle again. Fail on any changed invocation, node, policy,
    # stage, identity, review or boot.
    second = C.plain(observe_installed())
    checked_observation(second, review, state, approved)
    need(second == first and verify_target(current, target) == authority and
         original(journal, approved) == (review, pp, state),
         "broker_reboot_rollback_review_changed")
    result = {"schema": 1, "state": "rollback_preview_only", "binding": binding,
              "plan": plan, "rollback_order": list(reversed(T.STAGES)),
              "rollback_supported": False, "apply_supported": False,
              "native_target_verifier_implemented": False,
              "cloud_delivery_verified": False, "physical_tpm_verified": False}
    return {"proposal": result, "digest": T.digest(result)}


def native_preview(journal, approved, exclusive, verify_target, inspector=None):
    """Native read-only installed-state evidence; target verifier is external."""
    need(callable(exclusive) and callable(verify_target),
         "broker_reboot_rollback_review_callbacks_required")
    return preview(journal, approved,
                   lambda: B.native_assess(journal, approved, exclusive, inspector),
                   verify_target)
