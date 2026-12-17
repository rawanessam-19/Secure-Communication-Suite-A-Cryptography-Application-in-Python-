import threading
from collections import namedtuple

from crypto import block_cipher

EncryptedItem = namedtuple("EncryptedItem", "nonce ciphertext tag aad")
DecryptedItem = namedtuple("DecryptedItem", "plaintext ok error")

STOP = None


def _wipe(key):
    if isinstance(key, bytearray):
        for i in range(len(key)):
            key[i] = 0


class EncryptionWorker(threading.Thread):

    def __init__(self, plaintext_queue, ciphertext_queue, key=None):
        super().__init__(name="EncryptionWorker", daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = bytearray(key if key is not None
                             else block_cipher.generate_key())
        block_cipher._check_key(self.key)
        self.errors = []

    def run(self):
        while True:
            item = self.plaintext_queue.get()
            if item is STOP:
                self.ciphertext_queue.put(STOP)
                break
            plaintext, aad = item if isinstance(item, tuple) else (item, b"")
            try:
                nonce, ciphertext, tag = block_cipher.encrypt(
                    bytes(self.key), plaintext, aad)
            except (TypeError, ValueError) as exc:
                self.errors.append(exc)
                continue
            aad = aad.encode("utf-8") if isinstance(aad, str) else bytes(aad)
            self.ciphertext_queue.put(
                EncryptedItem(nonce, ciphertext, tag, aad))

    def destroy_key(self):
        _wipe(self.key)


class DecryptionWorker(threading.Thread):

    def __init__(self, ciphertext_queue, plaintext_queue, key):
        super().__init__(name="DecryptionWorker", daemon=True)
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue
        self.key = bytearray(key)
        block_cipher._check_key(self.key)

    def run(self):
        while True:
            item = self.ciphertext_queue.get()
            if item is STOP:
                self.plaintext_queue.put(STOP)
                break
            try:
                plaintext = block_cipher.decrypt(
                    bytes(self.key), item.nonce, item.ciphertext, item.tag,
                    item.aad)
                self.plaintext_queue.put(DecryptedItem(plaintext, True, None))
            except (block_cipher.IntegrityError, ValueError, TypeError,
                    AttributeError) as exc:
                self.plaintext_queue.put(
                    DecryptedItem(None, False, str(exc) or type(exc).__name__))

    def destroy_key(self):
        _wipe(self.key)
