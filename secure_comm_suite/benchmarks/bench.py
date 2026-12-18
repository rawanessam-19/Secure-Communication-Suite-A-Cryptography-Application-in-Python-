"""Reproducible, illustrative microbenchmarks for SecureChat primitives."""
import hashlib
import os
import platform
import sys
import time
from pathlib import Path

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.Hash import SHA256, MD5
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Protocol.KDF import PBKDF2


def measure(label, operation, repeats=3):
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        operation()
        samples.append(time.perf_counter() - start)
    return min(samples)


def run():
    payload_small = os.urandom(200)
    payload_large = os.urandom(1024 * 1024)
    aes_key, des_key = os.urandom(16), os.urandom(8)
    def aes_eax(payload):
        c = AES.new(aes_key, AES.MODE_EAX)
        c.encrypt_and_digest(payload)
    def des_ecb(payload):
        pad = payload + b"\0" * (-len(payload) % 8)
        DES.new(des_key, DES.MODE_ECB).encrypt(pad)
    key_holder = {}
    def gen_key():
        key_holder["key"] = RSA.generate(2048)
    keygen = measure("RSA-2048 key generation", gen_key, repeats=1)
    key = key_holder["key"]
    public = key.public_key()
    plaintext = os.urandom(32)
    wrapped = PKCS1_OAEP.new(public).encrypt(plaintext)
    signature_data = b"SecureChat benchmark message"
    signature = pss.new(key).sign(SHA256.new(signature_data))
    rows = [
        ("AES-128-EAX, 200 B", measure("AES", lambda: aes_eax(payload_small))),
        ("AES-128-EAX, 1 MiB", measure("AES", lambda: aes_eax(payload_large))),
        ("RSA-2048 key generation", keygen),
        ("RSA-OAEP wrap (32 B)", measure("wrap", lambda: PKCS1_OAEP.new(public).encrypt(plaintext))),
        ("RSA-OAEP unwrap (32 B)", measure("unwrap", lambda: PKCS1_OAEP.new(key).decrypt(wrapped))),
        ("RSA-PSS sign", measure("sign", lambda: pss.new(key).sign(SHA256.new(signature_data)))),
        ("RSA-PSS verify", measure("verify", lambda: pss.new(public).verify(SHA256.new(signature_data), signature))),
        ("SHA-256, 1 MiB", measure("sha256", lambda: hashlib.sha256(payload_large).digest())),
        ("MD5, 1 MiB", measure("md5", lambda: hashlib.md5(payload_large).digest())),
        ("PBKDF2-HMAC-SHA256, 600k", measure("pbkdf2", lambda: PBKDF2(b"benchmark-password", b"benchmark-salt", 32, 600000, hmac_hash_module=SHA256), repeats=1)),
        ("DES-ECB, 1 MiB (comparison only)", measure("des", lambda: des_ecb(payload_large))),
    ]
    header = (f"CPU: {platform.processor() or platform.machine()}  \n"
              f"OS: {platform.platform()}  \nPython: {sys.version.split()[0]}  \n"
              f"PyCryptodome: {__import__('Crypto').__version__}\n")
    lines = ["# SecureChat primitive benchmarks", "", header, "",
             "Times are the fastest of three runs (one run for key generation and PBKDF2); lower is faster. "
             "These are local microbenchmarks, not a security or capacity evaluation.", "",
             "| Operation | Seconds |", "|---|---:|"]
    lines.extend(f"| {name} | {elapsed:.6f} |" for name, elapsed in rows)
    report = "\n".join(lines) + "\n"
    print(report)
    out = Path(__file__).resolve().parents[2] / "docs" / "phase4" / "benchmarks.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")


if __name__ == "__main__":
    run()
