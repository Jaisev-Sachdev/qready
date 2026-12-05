from cryptography.hazmat.primitives.asymmetric import rsa


def main():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return key


if __name__ == "__main__":
    main()
