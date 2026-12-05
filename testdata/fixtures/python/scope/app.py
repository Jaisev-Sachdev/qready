"""Constant propagation follows Python scoping: function locals do not leak
into other functions, a name bound more than once is not resolved, and a
parameter shadows a module-level import of the same name."""
from cryptography.hazmat.primitives.asymmetric import ec, rsa
import jwt

KEY_SIZE = 3072
LEGACY = 1024
LEGACY = 2048  # rebound: no longer certain


def server():
    curve = ec.SECP256R1()
    return ec.generate_private_key(curve)


def client():
    curve = ec.SECP384R1()
    return ec.generate_private_key(curve)


def verify_internal(token, secret):
    algorithms = ["HS256"]
    return jwt.decode(token, secret, algorithms=algorithms)


def verify_partner(token, pubkey):
    algorithms = ["RS256"]
    return jwt.decode(token, pubkey, algorithms=algorithms)


def module_constant():
    return rsa.generate_private_key(65537, KEY_SIZE)


def rebound_constant():
    return rsa.generate_private_key(65537, LEGACY)


def shadow(rsa):
    return rsa.generate_private_key(65537, 512)


def local_wins():
    KEY_SIZE = 4096
    return rsa.generate_private_key(65537, KEY_SIZE)


class Keys:
    size = 1024

    def make(self):
        # class attributes are not visible as bare names inside methods
        return rsa.generate_private_key(65537, size)
