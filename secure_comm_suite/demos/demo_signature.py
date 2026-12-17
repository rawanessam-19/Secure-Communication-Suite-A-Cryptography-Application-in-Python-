from crypto import public_key as pk


alice = pk.generate_keypair()
bob = pk.generate_keypair()

message = "Transfer $100 to Bob"

print("=" * 55)
print("RSA DIGITAL SIGNATURE DEMONSTRATION")
print("=" * 55)

print("\n[1] ORIGINAL MESSAGE")
print(message)

signature = pk.sign_message(message, alice)

print("\n[2] DIGITAL SIGNATURE")
print("Signature length:", len(signature), "bytes")
print("Signature:", signature.hex()[:80] + "...")

print("\n[3] VERIFY ORIGINAL MESSAGE")

valid = pk.verify_signature(
    message,
    signature,
    alice.publickey()
)

print("Signature valid:", valid)

modified_message = "Transfer $900 to Bob"

print("\n[4] VERIFY MODIFIED MESSAGE")
print(modified_message)

valid_modified = pk.verify_signature(
    modified_message,
    signature,
    alice.publickey()
)

print("Signature valid:", valid_modified)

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
