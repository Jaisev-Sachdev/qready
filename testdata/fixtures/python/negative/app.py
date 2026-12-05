"""Docs: call rsa.generate_private_key(65537, 2048) to make an RSA key."""
import jwt

# ec.generate_private_key(ec.SECP256R1()) would be classical


def generate_private_key(public_exponent, key_size):
    return None


def run(key):
    generate_private_key(65537, 2048)
    msg = "ed25519.Ed25519PrivateKey.generate()"
    token = jwt.encode({"a": 1}, key, algorithm="HS256")
    return msg, token
