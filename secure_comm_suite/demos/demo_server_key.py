"""Demo of the server key pair (Phase 3 report): created on the first start,
loaded unchanged on later starts, never replaced by mistake."""

import os
import shutil
import tempfile

from keys import key_manager as km
from crypto.errors import KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import unwrap_session_key, wrap_session_key

base = os.path.join(tempfile.mkdtemp(), "server_data")
PASSPHRASE = "Server#Pass2026"

print("=" * 64)
print("SERVER KEY PAIR DEMONSTRATION")
print("=" * 64)

print("\n[1] FIRST START")
key, created = km.load_or_create_server_key(PASSPHRASE, base)
print("  created new key   :", created)
print("  server fingerprint:", fingerprint(key))
with open(os.path.join(base, km.SERVER_KEY_FILE), "rb") as f:
    print("  server_key.pem    :", f.readline().decode().strip())

print("\n[2] SERVER RESTART")
again, created = km.load_or_create_server_key(PASSPHRASE, base)
print("  created new key   :", created)
print("  same fingerprint  :", fingerprint(again) == fingerprint(key))

print("\n[3] CHANNEL KEY K_ch WRAPPED BY A CLIENT, UNWRAPPED AFTER RESTART")
k_ch = km.new_session_key()
wrapped = wrap_session_key(k_ch, key.publickey())
print("  K_ch              :", k_ch.hex())
print("  unwrapped         :", unwrap_session_key(wrapped, again).hex())

print("\n[4] WRONG PASSPHRASE")
try:
    km.load_or_create_server_key("Wrong#Pass2026", base)
except KeyLoadError as e:
    print("  start-up refused  -> KeyLoadError:", e)
print("  key file intact   :",
      fingerprint(km.load_server_key(PASSPHRASE, base)) == fingerprint(key))

print("\n[5] ACCIDENTAL OVERWRITE")
try:
    km.create_server_key(PASSPHRASE, base)
except km.CryptoError as e:
    print("  create again      -> CryptoError:", e)

print("\n" + "=" * 64)
print("DEMONSTRATION COMPLETED")
print("=" * 64)

shutil.rmtree(os.path.dirname(base))
