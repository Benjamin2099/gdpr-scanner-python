import os, hmac, hashlib, binascii
from typing import Optional, Tuple

# PBKDF2-HMAC-SHA256 in format: iterations$salt$hash (hex)
def verify_password(stored: str, password: str) -> bool:
    try:
        iterations_s, salt_hex, hash_hex = stored.split('$')
        iterations = int(iterations_s)
        salt = binascii.unhexlify(salt_hex.encode())
        expected = binascii.unhexlify(hash_hex.encode())
        test = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
        return hmac.compare_digest(test, expected)
    except Exception:
        return False

def hash_password(password: str, iterations: int = 390000) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
    return f"{iterations}${binascii.hexlify(salt).decode()}${binascii.hexlify(dk).decode()}"
