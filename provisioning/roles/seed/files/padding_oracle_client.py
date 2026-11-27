"""Tiny helper class for the Padding Oracle lab (stdlib only)."""
import socket


def xor(a, b):
    return bytearray(x ^ y for x, y in zip(a, b))


class PaddingOracle:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port))
        self.f = self.s.makefile("rwb")
        # First line from the oracle = hex(IV || ciphertext)
        self.ctext = bytearray.fromhex(self.f.readline().decode().strip())

    def decrypt(self, data):
        """Send IV||ciphertext, return 'Valid' or 'Invalid'."""
        self.f.write(bytes(data).hex().encode() + b"\n")
        self.f.flush()
        return self.f.readline().decode().strip()
