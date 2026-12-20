# 弱い暗号ルールの動作を固定するサンプル（`semgrep --test` が読む。実行はされない）。
# `ruleid:` の次の行は検知される（正例）、`ok:` の次の行は検知されない（誤検知の除外）。
import hashlib
import os
import random
import ssl

import requests
from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import modes

generated_iv = os.urandom(16)
user_salt = os.urandom(16)

# ruleid: weak-hash-python
hashlib.md5(b"x")
# ruleid: weak-hash-python
hashlib.sha1(b"x")
# ok: weak-hash-python
hashlib.md5(b"x", usedforsecurity=False)
# ok: weak-hash-python
hashlib.sha256(b"x")

# ruleid: weak-cipher-python
DES.new(b"12345678", DES.MODE_CBC)

# ruleid: ecb-mode-python
AES.new(b"k" * 16, AES.MODE_ECB)
# ok: ecb-mode-python
AES.new(b"k" * 16, AES.MODE_GCM)

# ruleid: short-rsa-key-python
rsa.generate_private_key(public_exponent=65537, key_size=1024)
# ok: short-rsa-key-python
rsa.generate_private_key(public_exponent=65537, key_size=2048)

# ruleid: tls-verify-disabled-python
requests.get("https://example.com", verify=False)
# ruleid: tls-verify-disabled-python
ssl._create_unverified_context()
# ok: tls-verify-disabled-python
requests.get("https://example.com", timeout=5)

# ruleid: static-iv-python
AES.new(b"k" * 16, AES.MODE_CBC, iv=b"0123456789abcdef")
# ruleid: static-iv-python
modes.CBC(b"0123456789abcdef")
# ok: static-iv-python
AES.new(b"k" * 16, AES.MODE_CBC, iv=generated_iv)

# ruleid: static-salt-python
hashlib.pbkdf2_hmac("sha256", b"pw", b"fixed-salt", 600000)
# ok: static-salt-python
hashlib.pbkdf2_hmac("sha256", b"pw", user_salt, 600000)

# ruleid: weak-random-python
reset_token = random.randint(100000, 999999)
# ok: weak-random-python
dice_roll = random.randint(1, 6)
