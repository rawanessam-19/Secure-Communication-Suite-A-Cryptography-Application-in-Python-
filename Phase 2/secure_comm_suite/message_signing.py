"""Canonical RSA-PSS message signing and verification for SecureChat."""
import base64
import hashlib
import json

from crypto.public_key import sign_message, verify_signature, import_public

ALGORITHM = "RSA-PSS-SHA256"


def canonical_message(sender, recipient, message_id, body, reply_to=None):
    payload = {
        "version": 1,
        "sender": str(sender),
        "recipient": str(recipient),
        "message_id": str(message_id),
        "reply_to": reply_to,
        "body": str(body),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign_chat_message(sender, recipient, message_id, body, private_key,
                      reply_to=None):
    data = canonical_message(sender, recipient, message_id, body, reply_to)
    return {
        "signature_algorithm": ALGORITHM,
        "message_hash": hashlib.sha256(data).hexdigest(),
        "signature": base64.b64encode(sign_message(data, private_key)).decode("ascii"),
    }


def verify_chat_message(item, public_key):
    try:
        if item.get("signature_algorithm") != ALGORITHM:
            return False
        data = canonical_message(item["sender"], item["recipient"],
                                 item["message_id"], item.get("body", item.get("text", "")),
                                 item.get("reply_to"))
        digest = hashlib.sha256(data).hexdigest()
        if digest != item.get("message_hash"):
            return False
        signature = base64.b64decode(item["signature"], validate=True)
        if len(signature) != public_key.size_in_bytes():
            return False
        return verify_signature(data, signature, public_key)
    except Exception:
        return False


def decode_public_key(pem):
    return import_public(pem.encode("ascii") if isinstance(pem, str) else pem)
