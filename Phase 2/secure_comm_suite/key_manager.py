
"""
Rawan's Phase 3 implementation:
1. Session-key sharing
2. Accepting shared session keys
3. Trusted-contact fingerprint verification

Uses RSA-OAEP, RSA-PSS and SHA-256.
Includes strict envelope and input validation.
"""

import base64
import binascii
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
FINGERPRINT_LENGTH = 64


def _normalise_fingerprint(value):
    """Validate and normalize a SHA-256 hexadecimal fingerprint."""
    if not isinstance(value, str):
        raise CryptoError("Fingerprint must be a string")

    normalized = "".join(
        ch for ch in value.upper() if ch not in " :-"
    )

    if (
        len(normalized) != FINGERPRINT_LENGTH
        or any(ch not in "0123456789ABCDEF" for ch in normalized)
    ):
        raise CryptoError("Invalid SHA-256 fingerprint format")

    return normalized


def verify_contact_fingerprint(contact_public_key, trusted_fingerprint):
    """Compare a contact's public key with a trusted fingerprint."""
    actual = fingerprint(contact_public_key)

    return hmac.compare_digest(
        _normalise_fingerprint(actual),
        _normalise_fingerprint(trusted_fingerprint),
    )


def _validate_identifier(value, field_name):
    """Ensure sender and recipient identifiers are valid."""
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 255
    ):
        raise CryptoError(f"Invalid {field_name}")


def _canonical_signed_data(envelope):
    """Serialize signed envelope fields consistently."""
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


def _decode_base64(value, field_name):
    """Decode a Base64 field and reject malformed input."""
    if not isinstance(value, str) or not value:
        raise KeyWrapError(f"Invalid {field_name}")

    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise KeyWrapError(f"Malformed {field_name}") from exc

    if not decoded:
        raise KeyWrapError(f"Empty {field_name}")

    return decoded


def share_session_key(
    session_key,
    recipient_public_key,
    sender_private_key,
    sender_id,
    recipient_id,
):
    """
    Share an AES session key securely.

    1. Encrypt the session key using RSA-OAEP.
    2. Include sender and recipient fingerprints.
    3. Sign the envelope using RSA-PSS.
    """

    if not isinstance(session_key, (bytes, bytearray)):
        raise CryptoError("Session key must be bytes")

    if len(session_key) not in SESSION_KEY_SIZES:
        raise CryptoError("Session key must be 16, 24 or 32 bytes")

    _validate_identifier(sender_id, "sender ID")
    _validate_identifier(recipient_id, "recipient ID")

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
                recipient_public_key,
            )
        ).decode("ascii"),
    }

    signature = sign_message(
        _canonical_signed_data(envelope),
        sender_private_key,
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
    Accept a shared session key only after validating:
    - Envelope structure and supported algorithms
    - Trusted sender fingerprint
    - Sender and recipient fingerprints
    - Recipient identity
    - Digital signature

    The session key is unwrapped only after successful verification.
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

    if set(envelope.keys()) != required:
        raise KeyWrapError("Missing or unexpected envelope fields")

    # Validate version and algorithm identifiers.
    if (
        type(envelope["version"]) is not int
        or envelope["version"] != ENVELOPE_VERSION
    ):
        raise KeyWrapError("Unsupported envelope version")

    if envelope["algorithm"] != WRAP_ALGORITHM:
        raise KeyWrapError("Unsupported wrapping algorithm")

    if envelope["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise KeyWrapError("Unsupported signature algorithm")

    try:
        _validate_identifier(envelope["sender_id"], "sender ID")
        _validate_identifier(envelope["recipient_id"], "recipient ID")

        if expected_recipient_id is not None:
            _validate_identifier(
                expected_recipient_id,
                "expected recipient ID",
            )

            if envelope["recipient_id"] != expected_recipient_id:
                raise KeyWrapError(
                    "Envelope addressed to another recipient"
                )

        # Validate fingerprint formats before comparison.
        _normalise_fingerprint(envelope["sender_fingerprint"])
        _normalise_fingerprint(envelope["recipient_fingerprint"])
        _normalise_fingerprint(trusted_sender_fingerprint)

        # Verify sender against independently trusted fingerprint.
        if not verify_contact_fingerprint(
            sender_public_key,
            trusted_sender_fingerprint,
        ):
            raise KeyWrapError("Untrusted sender fingerprint")

        # Verify sender key matches envelope.
        if not verify_contact_fingerprint(
            sender_public_key,
            envelope["sender_fingerprint"],
        ):
            raise KeyWrapError("Sender fingerprint mismatch")

        # Verify recipient key matches envelope.
        if not verify_contact_fingerprint(
            recipient_private_key.publickey(),
            envelope["recipient_fingerprint"],
        ):
            raise KeyWrapError("Recipient fingerprint mismatch")

        signature = _decode_base64(
            envelope["signature"],
            "signature",
        )

        wrapped_key = _decode_base64(
            envelope["wrapped_session_key"],
            "wrapped session key",
        )

        signed_data = _canonical_signed_data(envelope)

    except KeyWrapError:
        raise
    except (ValueError, TypeError, KeyError, CryptoError) as exc:
        raise KeyWrapError(
            "Malformed session-key envelope"
        ) from exc

    # Authenticate the envelope before unwrapping the session key.
    try:
        signature_valid = verify_signature(
            signed_data,
            signature,
            sender_public_key,
        )
    except Exception as exc:
        raise KeyWrapError("Signature verification failed") from exc

    if not signature_valid:
        raise KeyWrapError("Invalid envelope signature")

    # Unwrap only after all authentication checks pass.
    try:
        return unwrap_session_key(
            wrapped_key,
            recipient_private_key,
        )
    except Exception as exc:
        raise KeyWrapError("Unable to unwrap session key") from exc
