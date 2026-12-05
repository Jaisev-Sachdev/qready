from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, x25519


def legacy(pub, priv, data):
    ct = pub.encrypt(data, padding.PKCS1v15())
    sig = priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
    pub.verify(sig, data, padding=padding.PKCS1v15(), algorithm=hashes.SHA256())
    pad = padding.PKCS1v15()
    return ct, sig, pad


def chained():
    # One key-agreement finding for the chain, not one per method call.
    return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()


class Wrapper:
    def padding(self):
        return 0
