import queue
import threading
import unittest

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from app.crypto_workers import (DecryptionWorker, EncryptedItem,
                                EncryptionWorker)


def run_pipeline(messages, key=None, tamper=None):
    plain_q, cipher_q, mid_q, out_q = (queue.Queue() for _ in range(4))
    enc = EncryptionWorker(plain_q, cipher_q, key)
    dec = DecryptionWorker(mid_q, out_q, bytes(enc.key))
    enc.start()
    dec.start()
    for m in messages:
        plain_q.put(m)
    plain_q.put(None)
    encrypted = []
    while True:
        item = cipher_q.get(timeout=5)
        if item is None:
            break
        encrypted.append(item)
    for i, item in enumerate(encrypted):
        mid_q.put(tamper(i, item) if tamper else item)
    mid_q.put(None)
    results = []
    while True:
        item = out_q.get(timeout=5)
        if item is None:
            break
        results.append(item)
    enc.join(5)
    dec.join(5)
    return enc, encrypted, results


class SkeletonBugTests(unittest.TestCase):
    def test_original_skeleton_cannot_encrypt_twice(self):
        cipher = AES.new(get_random_bytes(16), AES.MODE_EAX)
        cipher.encrypt_and_digest(b"first")
        with self.assertRaises(TypeError):
            cipher.encrypt_and_digest(b"second")


class EncryptionWorkerTests(unittest.TestCase):
    def test_round_trip_many_messages_in_order(self):
        msgs = [f"message {i}".encode() for i in range(50)]
        _, _, results = run_pipeline(msgs)
        self.assertTrue(all(r.ok for r in results))
        self.assertEqual([r.plaintext for r in results], msgs)

    def test_fresh_nonce_for_every_message(self):
        _, encrypted, _ = run_pipeline([b"same text"] * 20)
        nonces = {e.nonce for e in encrypted}
        self.assertEqual(len(nonces), 20)
        self.assertEqual(len({e.ciphertext for e in encrypted}), 20)
        self.assertTrue(all(len(e.nonce) == 16 and len(e.tag) == 16
                            for e in encrypted))

    def test_str_input_and_aad(self):
        _, encrypted, results = run_pipeline([("héllo", "alice|bob|1")])
        self.assertEqual(encrypted[0].aad, b"alice|bob|1")
        self.assertEqual(results[0].plaintext, "héllo".encode())

    def test_stop_signal_passes_through(self):
        enc, encrypted, results = run_pipeline([])
        self.assertEqual(encrypted, [])
        self.assertEqual(results, [])
        self.assertFalse(enc.is_alive())

    def test_bad_input_is_skipped_not_fatal(self):
        enc, encrypted, results = run_pipeline([b"ok", 12345, b"ok2"])
        self.assertEqual([r.plaintext for r in results], [b"ok", b"ok2"])
        self.assertEqual(len(enc.errors), 1)

    def test_wrong_key_size_rejected(self):
        with self.assertRaises(ValueError):
            EncryptionWorker(queue.Queue(), queue.Queue(), b"short")

    def test_destroy_key_wipes(self):
        enc = EncryptionWorker(queue.Queue(), queue.Queue())
        enc.destroy_key()
        self.assertEqual(bytes(enc.key), bytes(16))


class DecryptionWorkerTests(unittest.TestCase):
    def flip(self, field):
        def tamper(i, item):
            if i != 1:
                return item
            value = bytearray(getattr(item, field))
            value[0] ^= 1
            return item._replace(**{field: bytes(value)})
        return tamper

    def test_tampered_ciphertext_rejected_others_fine(self):
        _, _, results = run_pipeline([b"a", b"b", b"c"],
                                     tamper=self.flip("ciphertext"))
        self.assertEqual([r.ok for r in results], [True, False, True])
        self.assertIsNone(results[1].plaintext)

    def test_tampered_tag_nonce_or_aad_rejected(self):
        for field in ("tag", "nonce"):
            _, _, results = run_pipeline([b"a", b"b"], tamper=self.flip(field))
            self.assertFalse(results[1].ok, field)
        _, _, results = run_pipeline(
            [(b"a", b"x"), (b"b", b"x")],
            tamper=lambda i, it: it._replace(aad=b"y") if i == 1 else it)
        self.assertFalse(results[1].ok)

    def test_wrong_key_rejected(self):
        plain_q, cipher_q, out_q = queue.Queue(), queue.Queue(), queue.Queue()
        enc = EncryptionWorker(plain_q, cipher_q)
        dec = DecryptionWorker(cipher_q, out_q, get_random_bytes(16))
        enc.start(); dec.start()
        plain_q.put(b"secret"); plain_q.put(None)
        self.assertFalse(out_q.get(timeout=5).ok)
        self.assertIsNone(out_q.get(timeout=5))

    def test_garbage_item_reported(self):
        q_in, q_out = queue.Queue(), queue.Queue()
        dec = DecryptionWorker(q_in, q_out, get_random_bytes(16))
        dec.start()
        q_in.put("not an EncryptedItem")
        q_in.put(None)
        self.assertFalse(q_out.get(timeout=5).ok)
        dec.join(5)


if __name__ == "__main__":
    unittest.main()
