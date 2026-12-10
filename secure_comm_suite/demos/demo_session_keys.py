"""Demo of the session-key life cycle (Phase 3 report): generation, signed
sharing, rotation after the message limit, replay protection and
destruction on logout."""

import time

from crypto.block_cipher import IntegrityError, decrypt_message, encrypt_message
from crypto.errors import KeyWrapError
from crypto.hashing import fingerprint
from crypto.public_key import generate_keypair

from keys import key_manager as km

alice, bob, eve = generate_keypair(), generate_keypair(), generate_keypair()
alice_fp = fingerprint(alice)       # Bob pinned this earlier

alice_keys = km.SessionKeyManager(max_messages=3)   # small limit for the demo
bob_keys = km.SessionKeyManager(max_messages=3)

print("=" * 64)
print("SESSION KEY LIFE CYCLE DEMONSTRATION")
print("=" * 64)

print("\n[1] GENERATE AND SHARE K_AB")
k1 = alice_keys.create_session_key("bob")
print("  K_AB v1            =", k1.hex())
envelope = km.share_session_key(k1, bob.publickey(), alice, "alice", "bob")
print("  envelope fields    =", ", ".join(envelope))
received = km.accept_shared_session_key(envelope, bob, alice.publickey(),
                                        alice_fp, "bob")
bob_keys.install_session_key("alice", received)
print("  Bob accepted key   ->", "same key" if received == k1 else "DIFFERENT")

print("\n[2] EVE POSES AS ALICE")
fake = km.share_session_key(km.new_session_key(), bob.publickey(), eve,
                            "alice", "bob")
try:
    km.accept_shared_session_key(fake, bob, eve.publickey(), alice_fp, "bob")
except KeyWrapError as e:
    print("  Eve's envelope     -> KeyWrapError:", e)

print("\n[3] ROTATION AFTER THE MESSAGE LIMIT")
for i in range(3):
    packet = encrypt_message(k1, f"message {i + 1}")
    decrypt_message(bob_keys.get_session_key("alice"), packet)
    alice_keys.record_message("bob")
print("  after 3 messages   -> needs rotation:", alice_keys.needs_rotation("bob"))


def share(partner, key):
    return km.share_session_key(key, bob.publickey(), alice, "alice", partner)


k2, packet = alice_keys.rotate_session_key("bob", share=share)
bob_keys.install_session_key("alice", km.accept_shared_session_key(
    packet, bob, alice.publickey(), alice_fp, "bob"))
print("  K_AB v%d            = %s (sent to Bob again)"
      % (alice_keys.get_key_info("bob")["version"], k2.hex()))
new_msg = encrypt_message(k2, "message after rotation")
try:
    decrypt_message(k1, new_msg)
except IntegrityError as e:
    print("  old key on new msg -> IntegrityError:", e)
print("  Bob reads new msg  ->",
      decrypt_message(bob_keys.get_session_key("alice"), new_msg))

print("\n[4] REPLAY ATTACKS ON KEY SHARES")
print("  envelope timestamp =", envelope["timestamp"],
      " nonce =", envelope["nonce"])
try:      # attacker resends Alice's recorded v1 share to roll Bob back
    km.accept_shared_session_key(envelope, bob, alice.publickey(), alice_fp,
                                 "bob")
except KeyWrapError as e:
    print("  resend old v1 share-> KeyWrapError:", e)
old_share = km.share_session_key(km.new_session_key(), bob.publickey(), alice,
                                 "alice", "bob")
try:      # the same kind of share, delivered 6 minutes later
    km.accept_shared_session_key(old_share, bob, alice.publickey(), alice_fp,
                                 "bob", clock=lambda: time.time() + 6 * 60)
except KeyWrapError as e:
    print("  share 6 min later  -> KeyWrapError:", e)
print("  Bob's key is still -> v2:",
      bob_keys.get_session_key("alice") == k2)

print("\n[5] LOGOUT")
print("  destroyed          =", alice_keys.destroy_session_keys(), "key(s)")
try:
    alice_keys.get_session_key("bob")
except km.SessionKeyError as e:
    print("  use after logout   -> SessionKeyError:", e)

print("\n" + "=" * 64)
print("DEMONSTRATION COMPLETED")
print("=" * 64)
