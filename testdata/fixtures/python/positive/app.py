from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, x25519, ed25519
import jwt
import paramiko
from nacl.public import PrivateKey

KEY_SIZE = 3072


def run(peer, pub, key):
    k = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)
    e = ec.generate_private_key(ec.SECP256R1())
    shared = e.exchange(ec.ECDH(), peer)
    sig = e.sign(b"m", ec.ECDSA(hashes.SHA256()))
    ct = pub.encrypt(b"m", padding.OAEP(mgf=None, algorithm=hashes.SHA256(), label=None))
    x = x25519.X25519PrivateKey.generate()
    s = ed25519.Ed25519PrivateKey.generate()
    tok = jwt.encode({"a": 1}, key, algorithm="RS256")
    jwt.decode(tok, key, algorithms=["ES256", "HS256"])
    hk = paramiko.RSAKey.generate(2048)
    sk = PrivateKey.generate()
    return k, shared, sig, ct, x, s, hk, sk
