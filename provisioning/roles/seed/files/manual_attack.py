#!/usr/bin/env python3
# Skeleton for Task 2 (Level 1, manual attack) - edit K and CC1 by hand each round.
from padding_oracle_client import PaddingOracle, xor

oracle = PaddingOracle('10.1.30.5', 5000)

# Get the IV + Ciphertext from the oracle
iv_and_ctext = bytearray(oracle.ctext)
IV = iv_and_ctext[00:16]
C1 = iv_and_ctext[16:32]   # 1st block of ciphertext
C2 = iv_and_ctext[32:48]   # 2nd block of ciphertext
print("C1: " + C1.hex())
print("C2: " + C2.hex())

# The initial value of D2 does not matter. Our job is to find its correct values.
D2 = bytearray(16)

# CC1 replaces C1 in the ciphertext. Set its bytes properly in each round.
CC1 = bytearray(16)

K = 1
for i in range(256):
    CC1[16 - K] = i
    status = oracle.decrypt(IV + CC1 + C2)
    if status == "Valid":
        print("Valid: i = 0x{:02x}".format(i))
        print("CC1: " + CC1.hex())

# Once you get all the bytes of D2, you can easily get P2
# P2 = xor(C1, D2)
# print("P2: " + P2.hex())
