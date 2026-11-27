#!/usr/bin/env python3
"""Padding oracle server for the SEED Labs "Padding Oracle Attack Lab" (KYPO port).

Protocol (same idea as the SEED oracle):
  - on connect the server sends  hex(IV || ciphertext)  + "\n"
  - the client sends             hex(IV || ciphertext)  + "\n"   (any number of times)
  - the server answers           "Valid" or "Invalid"            (PKCS#7 check only)

Level 1 (port 5000): fixed key and IV, known 29-byte debug plaintext (as in the lab PDF).
Level 2 (port 6000): new random key + IV on every connection, secret read from a file.
"""
import argparse
import os
import socketserver

from Crypto.Cipher import AES

# Level 1 constants (identical to the lab handout: IV 0102..0708 twice, 29-byte plaintext)
L1_KEY = bytes.fromhex("5365656450616464696e674f7261636c")
L1_IV = bytes.fromhex("01020304050607080102030405060708")
L1_PLAIN = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88] * 3 +
                 [0xaa, 0xbb, 0xcc, 0xdd, 0xee])


def pkcs7_pad(data, bs=16):
    n = bs - len(data) % bs
    return data + bytes([n]) * n


def padding_is_valid(block_plain):
    n = block_plain[-1]
    return 1 <= n <= 16 and block_plain[-n:] == bytes([n]) * n


class Handler(socketserver.StreamRequestHandler):
    level = 1
    secret = b""

    def handle(self):
        if self.level == 1:
            key, iv, plain = L1_KEY, L1_IV, L1_PLAIN
        else:
            key, iv, plain = os.urandom(16), os.urandom(16), self.secret
        ctext = AES.new(key, AES.MODE_CBC, iv).encrypt(pkcs7_pad(plain))
        self.wfile.write((iv + ctext).hex().encode() + b"\n")
        for line in self.rfile:
            try:
                data = bytes.fromhex(line.decode().strip())
                if len(data) < 32 or len(data) % 16:
                    raise ValueError("bad length")
                out = AES.new(key, AES.MODE_CBC, data[:16]).decrypt(data[16:])
                resp = "Valid" if padding_is_valid(out) else "Invalid"
            except ValueError:
                resp = "Invalid"
            self.wfile.write(resp.encode() + b"\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--level", type=int, choices=(1, 2), required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--secret-file", help="level 2: file holding the secret message")
    a = ap.parse_args()
    Handler.level = a.level
    if a.level == 2:
        with open(a.secret_file, "rb") as f:
            Handler.secret = f.read().strip()
    with Server(("0.0.0.0", a.port), Handler) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
