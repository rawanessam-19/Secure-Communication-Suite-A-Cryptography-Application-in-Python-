import queue

from app.crypto_workers import DecryptionWorker, EncryptionWorker


def main():
    plain_q, cipher_q, out_q = queue.Queue(), queue.Queue(), queue.Queue()
    enc = EncryptionWorker(plain_q, cipher_q)
    dec_in = queue.Queue()
    dec = DecryptionWorker(dec_in, out_q, bytes(enc.key))
    enc.start()
    dec.start()

    for text in ("Hello Bob", "Hello Bob", "Meet at 5"):
        plain_q.put(text)
    plain_q.put(None)

    items = []
    while (item := cipher_q.get()) is not None:
        items.append(item)
        print(f"nonce={item.nonce.hex()[:16]}...  ct={item.ciphertext.hex()}  "
              f"tag={item.tag.hex()[:16]}...")
    print("Same text twice -> different nonce and ciphertext:",
          items[0].ciphertext != items[1].ciphertext)

    bad = bytearray(items[2].ciphertext)
    bad[0] ^= 1
    items[2] = items[2]._replace(ciphertext=bytes(bad))
    for item in items:
        dec_in.put(item)
    dec_in.put(None)
    while (result := out_q.get()) is not None:
        print("decrypted:" if result.ok else "REJECTED:",
              result.plaintext.decode() if result.ok else result.error)
    enc.join()
    dec.join()
    enc.destroy_key()
    dec.destroy_key()


if __name__ == "__main__":
    main()
