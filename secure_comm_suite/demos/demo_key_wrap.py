from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

import config
from crypto import public_key as pk
from crypto.errors import KeyWrapError

bob = pk.generate_keypair()
eve = pk.generate_keypair()

session_key = get_random_bytes(config.AES_KEY_BYTES)
cipher = AES.new(session_key, AES.MODE_EAX)
ciphertext, tag = cipher.encrypt_and_digest(b"Meeting at 10, room 3")

wrapped = pk.wrap_session_key(session_key, bob.publickey())
print("session key      :", session_key.hex())
print("wrapped (%d B)  : %s..." % (len(wrapped), wrapped.hex()[:48]))

key = pk.unwrap_session_key(wrapped, bob)
print("unwrapped by Bob :", key.hex())
msg = AES.new(key, AES.MODE_EAX, nonce=cipher.nonce).decrypt_and_verify(ciphertext, tag)
print("Bob decrypts     :", msg.decode())

try:
    pk.unwrap_session_key(wrapped, eve)
except KeyWrapError as e:
    print("unwrap by Eve    : KeyWrapError -", e)

tampered = bytearray(wrapped)
tampered[100] ^= 0x01
try:
    pk.unwrap_session_key(bytes(tampered), bob)
except KeyWrapError as e:
    print("tampered (1 bit) : KeyWrapError -", e)
