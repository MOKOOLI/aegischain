# Cryptographic approval tokens

AegisChain includes a dependency-free approval-token primitive based on
HMAC-SHA256 and a durable SQLite nonce store.

## Token contract

The signed canonical JSON claims contain:
- schema version;
- exact action identifier;
- exact assessment/resource scope;
- integer UTC Unix issue and expiry times;
- a cryptographically random 32-byte nonce.

The verifier enforces a maximum 300-second lifetime, a 30-second future-clock
skew allowance, exact action/scope matching, constant-time signature comparison,
and atomic one-time nonce consumption using SQLite BEGIN IMMEDIATE.

## Policy integration

The tool authorization policy now requires a valid signed approval token for
destructive calls when require_approval_for_destructive is enabled. The token
is bound to the exact tool.execute:<tool_name> action and to both the policy
identifier and requesting principal. A replay, mismatch, invalid signature,
expired token, or unavailable nonce store fails closed. The legacy
human_approved=True boolean is intentionally ignored: a UI boolean is not
proof of authenticated approval.

## Key management and trust boundary

HMAC is a shared-secret design: any party holding the key can mint approvals.
The key must contain at least 256 bits of entropy and be provisioned out-of-band,
kept out of source control, and readable only by the trusted service identity.
The nonce database directory must also be writable only by that identity.
This module does not implement key rotation, asymmetric signer identity,
hardware-backed keys, or a remote approval service.

The policy primitive still does not authenticate the requesting principal or
sandbox tool execution. Callers must authenticate identities independently and
must invoke policy evaluation immediately before execution without a bypass path.

No network calls, transaction signing, wallet access, or public-chain actions
are implemented.
