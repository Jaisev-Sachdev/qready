import oqs


def kem():
    with oqs.KeyEncapsulation("FrodoKEM-640-AES") as k:
        pass
    h = oqs.KeyEncapsulation("HQC-128")
    return k, h


def sign(msg):
    falcon = oqs.Signature("Falcon-512")
    with oqs.Signature("Dilithium3") as s:
        return s.sign(msg), falcon
