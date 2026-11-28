"""Explicit primary-only Postfix TPM Broker adapter (candidate, not installed).

The normal transport CLI, sidecar, staged, mapped and software signing paths
are unchanged. The future trusted isolated Postfix launcher must call run()
instead of the normal transport entrypoint after deploying this module and
the verified IPC client. No automatic fallback, route edit, installer
activation or live cloud traffic is performed by this module itself.
"""
import m365_tpm_broker_identity as identity
import m365_tpm_broker_protocol as protocol
import m365_tpm_broker_service as service
import m365_xoauth2_transport as transport


class PrimaryBroker:
    def __init__(self):
        self._snapshot = None

    def load(self):
        self._snapshot = None
        try:
            accounts = service.lookup_accounts()
            service.require_process(accounts, signer=False)
            snapshot = identity.read_primary_snapshot()
            config = snapshot.configuration()
            protocol.require_primary_identity(config)
            self._snapshot = snapshot
            return config
        except Exception:
            # Fixed diagnostics only, even if an unexpected dependency
            # exception contains a path, account data or token material.
            raise transport.TransientError(
                "Primary TPM broker identity or Postfix context unavailable") from None

    def assertion(self, config):
        try:
            if self._snapshot is None or config != self._snapshot.configuration():
                raise protocol.BrokerProtocolError("broker_delivery_identity_changed")
            protocol.require_primary_identity(config)
            # The IPC client's verified before/after snapshot must match
            # the one used to select the sender and token client ID.
            result = service.request_primary_assertion(expected_snapshot=self._snapshot)
            return result
        except Exception:
            raise transport.TransientError(
                "Primary TPM broker assertion unavailable; no direct signing fallback") from None


def run(argv=None):
    """Explicit candidate caller; not reachable from existing transport CLI."""
    return transport.run(argv, primary_broker=PrimaryBroker())
