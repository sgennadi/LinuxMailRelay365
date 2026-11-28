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


CLIENT_PHASES = ("accounts", "context", "identity", "schema", "snapshot", "ipc")
CLIENT_DIAGNOSTIC_CODES = service.DIAGNOSTIC_CODES | {"unclassified"}


def diagnostic(phase, exc, message):
    # The bounded marker is first, so Postfix's short pipe log cannot
    # truncate the code. Never emit untrusted exception strings.
    if phase not in CLIENT_PHASES:
        phase = "snapshot"
    code = str(exc) if isinstance(exc, protocol.BrokerProtocolError) else ""
    if code not in CLIENT_DIAGNOSTIC_CODES:
        code = "unclassified"
    return transport.TransientError("LMR365_BROKER_CLIENT=" + phase + ":" + code + "; " + message)


class PrimaryBroker:
    def __init__(self):
        self._snapshot = None

    def load(self):
        self._snapshot = None
        phase = "accounts"
        try:
            accounts = service.lookup_accounts()
            phase = "context"
            service.require_process(accounts, signer=False)
            phase = "identity"
            snapshot = identity.read_primary_snapshot()
            phase = "schema"
            config = snapshot.configuration()
            protocol.require_primary_identity(config)
            self._snapshot = snapshot
            return config
        except Exception as exc:
            raise diagnostic(phase, exc,
                "Primary TPM broker identity or Postfix context unavailable") from None

    def assertion(self, config):
        phase = "snapshot"
        try:
            if self._snapshot is None or config != self._snapshot.configuration():
                raise protocol.BrokerProtocolError("broker_delivery_identity_changed")
            protocol.require_primary_identity(config)
            # The IPC client's verified before/after snapshot must match
            # the one used to select the sender and token client ID.
            phase = "ipc"
            result = service.request_primary_assertion(expected_snapshot=self._snapshot)
            return result
        except Exception as exc:
            raise diagnostic(phase, exc,
                "Primary TPM broker assertion unavailable; no direct signing fallback") from None


def run(argv=None):
    """Explicit candidate caller; not reachable from existing transport CLI."""
    return transport.run(argv, primary_broker=PrimaryBroker())
