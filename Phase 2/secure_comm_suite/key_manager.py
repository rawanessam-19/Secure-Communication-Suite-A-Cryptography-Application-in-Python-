
"""
Rawan's Phase 3 implementation:
1. Session-key sharing
2. Accepting shared session keys
3. Trusted-contact fingerprint verification

Uses the existing RSA-OAEP, RSA-PSS and SHA-256 modules.
"""

import base64
import hmac
import json

from crypto.errors import CryptoError, KeyWrapError
from crypto.hashing import fingerprint
from crypto.public_key import (
    SESSION_KEY_SIZES,
    sign_message,
    verify_signature,
    wrap_session_key,
    unwrap_session_key,
)

ENVELOPE_VERSION = 1
WRAP_ALGORITHM = "RSA-OAEP-SHA256"
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"


def _normalise_fingerprint(value):
    if not isinstance(value, str):
        raise CryptoError("Fingerprint must be a string")

    normalized = "".join(
        ch for ch in value.upper() if ch not in " :-"
    )

    if not normalized or any(
        ch not in "0123456789ABCDEF" for ch in normalized
    ):
        raise CryptoError("Invalid fingerprint format")

    return normalized


def verify_contact_fingerprint(contact_public_key, trusted_fingerprint):
    """
    Verify a contact's public key against a previously trusted fingerprint.
    """
    actual = fingerprint(contact_public_key)

    return hmac.compare_digest(
        _normalise_fingerprint(actual),
        _normalise_fingerprint(trusted_fingerprint),
    )


def _canonical_signed_data(envelope):
    """
    Serialize the envelope fields consistently before signing/verifying.
    """
    fields = {
        "version": envelope["version"],
        "algorithm": envelope["algorithm"],
        "signature_algorithm": envelope["signature_algorithm"],
        "sender_id": envelope["sender_id"],
        "recipient_id": envelope["recipient_id"],
        "sender_fingerprint": envelope["sender_fingerprint"],
        "recipient_fingerprint": envelope["recipient_fingerprint"],
        "wrapped_session_key": envelope["wrapped_session_key"],
    }

    return json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def share_session_key(
    session_key,
    recipient_public_key,
    sender_private_key,
    sender_id,
    recipient_id,
):
    """
    Securely share an AES session key.

    1. Wrap the session key using recipient RSA public key (OAEP).
    2. Sign the sharing envelope using sender RSA private key (PSS).
    3. Include both public-key fingerprints.
    """

    if not isinstance(session_key, (bytes, bytearray)):
        raise CryptoError("Session key must be bytes")

    if len(session_key) not in SESSION_KEY_SIZES:
        raise CryptoError("Session key must be 16, 24 or 32 bytes")

    if not isinstance(sender_id, str) or not sender_id.strip():
        raise CryptoError("Invalid sender ID")

    if not isinstance(recipient_id, str) or not recipient_id.strip():
        raise CryptoError("Invalid recipient ID")

    envelope = {
        "version": ENVELOPE_VERSION,
        "algorithm": WRAP_ALGORITHM,
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "sender_fingerprint": fingerprint(
            sender_private_key.publickey()
        ),
        "recipient_fingerprint": fingerprint(
            recipient_public_key
        ),
        "wrapped_session_key": base64.b64encode(
            wrap_session_key(
                bytes(session_key),
                recipient_public_key
            )
        ).decode("ascii"),
    }

    signature = sign_message(
        _canonical_signed_data(envelope),
        sender_private_key
    )

    envelope["signature"] = base64.b64encode(
        signature
    ).decode("ascii")

    return envelope


def accept_shared_session_key(
    envelope,
    recipient_private_key,
    sender_public_key,
    trusted_sender_fingerprint,
    expected_recipient_id=None,
):
    """
    Accept a shared session key only after verifying:
    - Sender's trusted fingerprint
    - Sender's digital signature
    - Recipient's fingerprint
    - Recipient identity (if provided)
    """

    if not isinstance(envelope, dict):
        raise KeyWrapError("Invalid envelope")

    required = {
        "version",
        "algorithm",
        "signature_algorithm",
        "sender_id",
        "recipient_id",
        "sender_fingerprint",
        "recipient_fingerprint",
        "wrapped_session_key",
        "signature",
    }

    if set(envelope) != required:
        raise KeyWrapError("Missing or unexpected envelope fields")

    if envelope["version"] != ENVELOPE_VERSION:
        raise KeyWrapError("Unsupported envelope version")

    if envelope["algorithm"] != WRAP_ALGORITHM:
        raise KeyWrapError("Unsupported wrapping algorithm")

    if envelope["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise KeyWrapError("Unsupported signature algorithm")

    if (
        expected_recipient_id is not None
        and envelope["recipient_id"] != expected_recipient_id
    ):
        raise KeyWrapError("Envelope addressed to another recipient")

    try:
        # Verify the sender against the independently trusted fingerprint.
        if not verify_contact_fingerprint(
            sender_public_key,
            trusted_sender_fingerprint
        ):
            raise KeyWrapError("Untrusted sender fingerprint")

        # Verify that the sender key matches the envelope.
        if not verify_contact_fingerprint(
            sender_public_key,
            envelope["sender_fingerprint"]
        ):
            raise KeyWrapError("Sender fingerprint mismatch")

        # Verify the recipient key matches the envelope.
        if not verify_contact_fingerprint(
            recipient_private_key.publickey(),
            envelope["recipient_fingerprint"]
        ):
            raise KeyWrapError("Recipient fingerprint mismatch")

        signature = base64.b64decode(
            envelope["signature"],
            validate=True
        )

        wrapped_key = base64.b64decode(
            envelope["wrapped_session_key"],
            validate=True
        )

        signed_data = _canonical_signed_data(envelope)

    except KeyWrapError:
        raise
    except (ValueError, TypeError, KeyError, CryptoError) as exc:
        raise KeyWrapError("Malformed session-key envelope") from exc

    # Verify authenticity before releasing the session key.
    if not verify_signature(
        signed_data,
        signature,
        sender_public_key
    ):
        raise KeyWrapError("Invalid envelope signature")

    # Recover the session key using the recipient's private key.
    return unwrap_session_key(
        wrapped_key,
        recipient_private_key
    )
