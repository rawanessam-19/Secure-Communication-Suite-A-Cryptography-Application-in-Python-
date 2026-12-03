
"""Demonstration of RSA-PSS digital signatures."""

from crypto import public_key as pk


# Alice and Bob generate their RSA key pairs.
alice = pk.generate_keypair()
bob = pk.generate_keypair()

# Alice writes a message.
message = "Transfer $100 to Bob"

print("=" * 55)
print("RSA DIGITAL SIGNATURE DEMONSTRATION")
print("=" * 55)

print("\n[1] ORIGINAL MESSAGE")
print(message)

# Alice signs the message with her private key.
signature = pk.sign_message(message, alice)

print("\n[2] DIGITAL SIGNATURE")
print("Signature length:", len(signature), "bytes")
print("Signature:", signature.hex()[:80] + "...")

# Bob verifies using Alice's public key.
print("\n[3] VERIFY ORIGINAL MESSAGE")

valid = pk.verify_signature(
    message,
    signature,
    alice.publickey()
)

print("Signature valid:", valid)

# Eve modifies the message.
modified_message = "Transfer $900 to Bob"

print("\n[4] VERIFY MODIFIED MESSAGE")
print(modified_message)

valid_modified = pk.verify_signature(
    modified_message,
    signature,
    alice.publickey()
)

print("Signature valid:", valid_modified)

# Bob tries to verify using his own public key.
print("\n[5] VERIFY USING WRONG PUBLIC KEY")

wrong_key_result = pk.verify_signature(
    message,
    signature,
    bob.publickey()
)

print("Signature valid:", wrong_key_result)

print("\n" + "=" * 55)
print("DEMONSTRATION COMPLETED")
print("=" * 55)
