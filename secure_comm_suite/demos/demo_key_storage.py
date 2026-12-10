"""Quick demo of key storage and private-key protection (Phase 3 report screenshot)."""

import os
import shutil
import tempfile

from keys import key_manager as km
from crypto.errors import KeyLoadError
from crypto.hashing import fingerprint

base = tempfile.mkdtemp()          # demo folder, deleted at the end

# registration: generate the key pair and store it
km.create_identity("alice", "Alice#Pass2026", base)
folder = os.path.join(base, "alice")
print("files saved      :", ", ".join(sorted(os.listdir(folder))))

with open(os.path.join(folder, km.PRIVATE_KEY_FILE), "rb") as f:
    print("private_key.pem  :", f.readline().decode().strip())

# login: unlock the private key with the password
key = km.load_identity("alice", "Alice#Pass2026", base)
print("load (right pw)  : OK, RSA-%d private key" % key.size_in_bits())
print("fingerprint      :", fingerprint(key))

try:
    km.load_identity("alice", "wrong password", base)
except KeyLoadError as e:
    print("load (wrong pw)  : KeyLoadError -", e)

# password change keeps the same key pair
km.change_identity_password("alice", "Alice#Pass2026", "New#Pass2026", base)
key2 = km.load_identity("alice", "New#Pass2026", base)
print("after pw change  : same fingerprint =", fingerprint(key2) == fingerprint(key))

# an attacker swaps the public key file
km.save_public_key(km.generate_keypair(), os.path.join(folder, km.PUBLIC_KEY_FILE))
try:
    km.load_identity("alice", "New#Pass2026", base)
except KeyLoadError as e:
    print("swapped pub key  : KeyLoadError -", e)

shutil.rmtree(base)
