"""Demo of contact pinning / trust on first use (Phase 3 report).

Alice's client receives Bob's public key from the server directory. Later a
compromised server hands out Mallory's key under Bob's name."""

import json
import os
import shutil
import tempfile

from keys import key_manager as km
from crypto.errors import KeyWrapError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, generate_keypair

base = tempfile.mkdtemp()          # plays the role of client_data/
alice, bob, mallory = generate_keypair(), generate_keypair(), generate_keypair()

print("=" * 64)
print("CONTACT PINNING (TRUST ON FIRST USE) DEMONSTRATION")
print("=" * 64)

print("\n[1] FIRST TIME ALICE SEES BOB'S KEY")
result = km.check_contact("alice", "bob", export_public(bob), base)
print("  status            :", result["status"])
print("  pinned fingerprint:", result["fingerprint"])
with open(os.path.join(base, "alice", km.CONTACTS_FILE), encoding="utf-8") as f:
    print("  contacts.json     :", json.dumps(json.load(f)["contacts"]["bob"]))

print("\n[2] BOB'S KEY ARRIVES AGAIN")
print("  status            :",
      km.check_contact("alice", "bob", export_public(bob), base)["status"])

print("\n[3] SERVER HANDS OUT MALLORY'S KEY AS 'bob'")
try:
    km.check_contact("alice", "bob", export_public(mallory), base)
except km.ContactKeyChangedError as e:
    for line in str(e).splitlines():
        print("  " + line)
print("  pin unchanged     :",
      km.get_contact_fingerprint("alice", "bob", base) == fingerprint(bob))

print("\n[4] ALICE AND BOB COMPARE FINGERPRINTS IN PERSON")
said_by_bob = fingerprint(bob).replace(":", " ")
print("  matches pinned    :",
      km.mark_contact_verified("alice", "bob", said_by_bob, base))
print("  verified_in_person:",
      km.list_contacts("alice", base)["bob"]["verified_in_person"])

print("\n[5] PINNED FINGERPRINT PROTECTS SESSION-KEY SHARING")
trusted = km.get_contact_fingerprint("alice", "bob", base)
k_ab = km.new_session_key()
envelope = km.share_session_key(k_ab, alice.publickey(), bob, "bob", "alice")
received = km.accept_shared_session_key(envelope, alice, bob.publickey(),
                                        trusted, "alice")
print("  share from Bob    -> accepted, same key:", received == k_ab)
fake = km.share_session_key(km.new_session_key(), alice.publickey(), mallory,
                            "bob", "alice")
try:
    km.accept_shared_session_key(fake, alice, mallory.publickey(), trusted,
                                 "alice")
except KeyWrapError as e:
    print("  share from Mallory-> KeyWrapError:", e)

print("\n" + "=" * 64)
print("DEMONSTRATION COMPLETED")
print("=" * 64)

shutil.rmtree(base)
