import hashlib
from Crypto.Cipher import AES, DES
from Crypto.PublicKey import RSA

SECRET_KEY = 'abc12345xyz'
digest = hashlib.md5(b'data').hexdigest()
cipher = AES.new(key, AES.MODE_ECB)
old = DES.new(key, DES.MODE_CBC)
rsa_key = RSA.generate(1024)