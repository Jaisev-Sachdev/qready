import ssl

ctx = ssl.create_default_context()
ctx.set_ecdh_curve("prime256v1")
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
legacy = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
