"""Strict command envelope and refusal without live host changes."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock

path = Path(__file__).resolve().parents[1] / "linux/manage-primary-tpm-broker-candidate.py"
spec = importlib.util.spec_from_file_location("managed_broker_command", str(path))
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


def sample(action="review"):
    value = {"version": 1, "nonce": "a"*64, "action": action, "maintenance": None,
             "approval": None, "maintenance_confirmation": None, "confirmation": None,
             "uid": None, "gid": None}
    if action != "review":
        value.update(maintenance="b"*64, maintenance_confirmation=P.MAINTENANCE,
                     confirmation=P.CONFIRMATIONS[action])
        if action == "prepare":
            value.update(uid=850,gid=850)
        else:
            value.update(approval="c"*64)
    return value


class ManagedCommandTests(unittest.TestCase):
    def test_exact_action_schemas_and_duplicate_keys(self):
        for action in P.CONFIRMATIONS:
            value = sample(action)
            self.assertEqual(P.request(json.dumps(value).encode()),value)
        raw = json.dumps(sample()).replace('"version": 1','"version": 1, "version": 1')
        for bad in (raw.encode(),b"x"*4097,b'[]'):
            with self.assertRaises(ValueError):
                P.request(bad)
        for update in ({"uid":True},{"uid":200},{"approval":"c"*64},
                       {"maintenance_confirmation":None},{"confirmation":"APPLY"},
                       {"extra":"value"},{"version":True},{"nonce":"A"*64}):
            with self.assertRaises(ValueError):
                P.request(json.dumps(dict(sample("prepare"),**update)).encode())

    def test_review_and_prepare_cannot_claim_native_system_completion(self):
        M, I = Mock(), Mock()
        M.native_review.return_value = {"digest":"b"*64,"kernel_exclusion_proven":False,
                                        "operator_exclusion_required":True}
        receipt = P.dispatch(sample(),M,I)
        self.assertEqual(receipt["maintenance"],"b"*64)
        self.assertFalse(receipt["journal_written"])
        I.run.assert_not_called()
        I.run.return_value = {"state":"install_review_prepared","approval":"c"*64,
                              "changes_applied":False,"production_ready":False}
        receipt = P.dispatch(sample("prepare"),M,I)
        self.assertEqual(receipt["approval"],"c"*64)
        self.assertTrue(receipt["journal_written"])
        self.assertFalse(receipt["system_state_verified"])
        I.run.assert_called_once_with("prepare","b"*64,P.MAINTENANCE,
            P.CONFIRMATIONS["prepare"],approval=None,uid=850,gid=850)

    def test_apply_and_rollback_bind_exact_approval_and_receipt(self):
        M, I = Mock(), Mock()
        for action,state in (("apply","installed"),("rollback","rolled_back")):
            result = {"state":state,"approval":"c"*64,"journal":"d"*64,
                      "production_ready":False,"cloud_delivery_verified":False,
                      "physical_tpm_verified":False}
            I.run.return_value = result
            receipt = P.dispatch(sample(action),M,I)
            self.assertEqual(receipt["state"],state)
            self.assertEqual(receipt["nonce"],"a"*64)
            self.assertTrue(receipt["system_state_verified"])
            self.assertFalse(receipt["automatic_retry"])
            I.run.return_value = dict(result, approval="e"*64)
            with self.assertRaises(ValueError):
                P.dispatch(sample(action),M,I)
        M.native_review.assert_not_called()

    def test_invalid_request_never_dispatches_and_backend_error_is_not_success(self):
        M, I = Mock(), Mock()
        with self.assertRaises(ValueError):
            P.dispatch(dict(sample("apply"),approval=None),M,I)
        I.run.assert_not_called()
        I.run.side_effect = RuntimeError("fixture")
        with self.assertRaises(RuntimeError):
            P.dispatch(sample("apply"),M,I)
        self.assertEqual(I.run.call_count,1)

    def test_prepared_review_envelope_does_not_accept_mutation_fields(self):
        good={"version":1,"nonce":"a"*64}
        self.assertEqual(P.prepared_request(json.dumps(good).encode()),good)
        for bad in (dict(good,action="apply"),dict(good,uid=850),dict(good,nonce="invalid"),dict(good,version=True)):
            with self.assertRaises(ValueError):
                P.prepared_request(json.dumps(bad).encode())

    def test_expected_journal_is_only_accepted_for_rollback_and_forwarded(self):
        M,I=Mock(),Mock()
        value=dict(sample("rollback"),expected_journal="d"*64)
        I.run.return_value={"state":"rolled_back","approval":"c"*64,"journal":"e"*64,
            "production_ready":False,"cloud_delivery_verified":False,"physical_tpm_verified":False}
        self.assertEqual(P.dispatch(value,M,I)["state"],"rolled_back")
        self.assertEqual(I.run.call_args.kwargs["expected_journal"],"d"*64)
        for bad in (dict(sample("apply"),expected_journal="d"*64),dict(value,expected_journal=None)):
            with self.assertRaises(ValueError):
                P.dispatch(bad,M,I)

    def test_recovery_prepare_command_has_separate_exact_envelope(self):
        good={"version":1,"nonce":"a"*64,"maintenance":"b"*64,"install_approval":"c"*64,
              "install_journal":"d"*64,"target_review":"e"*64,"proposal":"f"*64,
              "confirmation":P.RECOVERY_PREPARE,"maintenance_confirmation":P.MAINTENANCE}
        self.assertEqual(P.recovery_prepare_request(json.dumps(good).encode()),good)
        for bad in (dict(good,confirmation=P.CONFIRMATIONS["rollback"]),
                    dict(good,proposal=good["install_approval"]),dict(good,action="execute"),
                    dict(good,version=True)):
            with self.assertRaises(ValueError):
                P.recovery_prepare_request(json.dumps(bad).encode())


    def test_recovery_execute_has_distinct_confirmation_and_initial_cursor(self):
        good={"version":1,"nonce":"a"*64,"maintenance":"b"*64,"install_approval":"c"*64,
              "install_journal":"d"*64,"target_review":"e"*64,"proposal":"f"*64,
              "initial_recovery_journal":"1"*64,"confirmation":P.RECOVERY_EXECUTE,
              "maintenance_confirmation":P.MAINTENANCE}
        self.assertEqual(P.recovery_prepare_request(json.dumps(good).encode(), execute=True),good)
        for bad in (dict(good,confirmation=P.RECOVERY_PREPARE),
                    dict(good,initial_recovery_journal=good["install_journal"]),
                    dict(good,initial_recovery_journal=None),dict(good,action="resume")):
            with self.assertRaises(ValueError):
                P.recovery_prepare_request(json.dumps(bad).encode(), execute=True)
        missing=dict(good)
        del missing["initial_recovery_journal"]
        with self.assertRaises(ValueError):
            P.recovery_prepare_request(json.dumps(missing).encode(),execute=True)
        with self.assertRaises(ValueError):
            P.recovery_prepare_request(json.dumps(good).encode())


    def test_historical_identity_binding_is_prepare_apply_only(self):
        M,I=Mock(),Mock()
        for action in ("prepare","apply"):
            value=dict(sample(action),expected_identity="d"*64)
            self.assertEqual(P.request(json.dumps(value).encode()),value)
            I.run.return_value={"state":"install_review_prepared" if action=="prepare" else "installed",
                "approval":"c"*64,"journal":"e"*64,"changes_applied":False,
                "production_ready":False,"cloud_delivery_verified":False,"physical_tpm_verified":False}
            P.dispatch(value,M,I)
            self.assertEqual(I.run.call_args.kwargs["expected_identity"],"d"*64)
            for invalid in ("wrong",None,True):
                with self.assertRaises(ValueError):
                    P.request(json.dumps(dict(value,expected_identity=invalid)).encode())
        for action in ("review","rollback"):
            with self.assertRaises(ValueError):
                P.request(json.dumps(dict(sample(action),expected_identity="d"*64)).encode())


if __name__ == "__main__":
    unittest.main()
