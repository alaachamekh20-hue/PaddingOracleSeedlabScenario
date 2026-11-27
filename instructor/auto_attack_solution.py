#!/usr/bin/env python3
"""INSTRUCTOR ONLY - reference solution for Task 4 (do not ship to students)."""
import sys
sys.path.insert(0, "../provisioning/roles/seed/files")
from padding_oracle_client import PaddingOracle, xor

HOST = sys.argv[1] if len(sys.argv) > 1 else "10.1.30.5"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 6000

oracle = PaddingOracle(HOST, PORT)
data = bytes(oracle.ctext)
blocks = [data[i:i + 16] for i in range(0, len(data), 16)]  # [IV, C1, C2, ...]


def recover_D(c):
    """Recover D(c) = AES-decrypt(c) (before the CBC xor) one byte at a time."""
    D = bytearray(16)
    for k in range(1, 17):
        pos = 16 - k
        cc = bytearray(16)
        for j in range(1, k):                       # force known tail to value k
            cc[16 - j] = D[16 - j] ^ k
        for g in range(256):
            cc[pos] = g
            if oracle.decrypt(bytes(cc) + c) != "Valid":
                continue
            if k == 1:                              # rule out accidental ...02 02 etc.
                t = bytearray(cc); t[pos - 1] ^= 0xFF
                if oracle.decrypt(bytes(t) + c) != "Valid":
                    continue
            D[pos] = g ^ k
            break
        else:
            raise RuntimeError("no valid byte at position %d" % pos)
    return D


plain = b""
for i in range(1, len(blocks)):
    plain += bytes(xor(recover_D(blocks[i]), blocks[i - 1]))
print("raw   :", plain.hex())
print("plain :", plain[:-plain[-1]])
