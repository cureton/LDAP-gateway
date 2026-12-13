"""Password hashing, NT hash for Samba, policy checks, at-rest encryption."""
import hashlib
import hmac
import os
import struct

from cryptography.fernet import Fernet, InvalidToken


# --------------------------------------------------------------------------- #
# MD4 (RFC 1320). OpenSSL 3 usually disables it, but Samba's NT hash needs it.
# --------------------------------------------------------------------------- #
def _md4(data: bytes) -> bytes:
    def F(x, y, z): return (x & y) | (~x & z)
    def G(x, y, z): return (x & y) | (x & z) | (y & z)
    def H(x, y, z): return x ^ y ^ z
    def rotl(v, s): v &= 0xFFFFFFFF; return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF

    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[off:off + 64])
        A, B, C, D = a, b, c, d
        for i in range(16):
            k = i
            s = (3, 7, 11, 19)[i % 4]
            if i % 4 == 0: A = rotl(A + F(B, C, D) + X[k], s)
            elif i % 4 == 1: D = rotl(D + F(A, B, C) + X[k], s)
            elif i % 4 == 2: C = rotl(C + F(D, A, B) + X[k], s)
            else: B = rotl(B + F(C, D, A) + X[k], s)
        for i, k in enumerate((0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)):
            s = (3, 5, 9, 13)[i % 4]
            if i % 4 == 0: A = rotl(A + G(B, C, D) + X[k] + 0x5A827999, s)
            elif i % 4 == 1: D = rotl(D + G(A, B, C) + X[k] + 0x5A827999, s)
            elif i % 4 == 2: C = rotl(C + G(D, A, B) + X[k] + 0x5A827999, s)
            else: B = rotl(B + G(C, D, A) + X[k] + 0x5A827999, s)
        for i, k in enumerate((0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)):
            s = (3, 9, 11, 15)[i % 4]
            if i % 4 == 0: A = rotl(A + H(B, C, D) + X[k] + 0x6ED9EBA1, s)
            elif i % 4 == 1: D = rotl(D + H(A, B, C) + X[k] + 0x6ED9EBA1, s)
            elif i % 4 == 2: C = rotl(C + H(D, A, B) + X[k] + 0x6ED9EBA1, s)
            else: B = rotl(B + H(C, D, A) + X[k] + 0x6ED9EBA1, s)
        a, b, c, d = [(x + y) & 0xFFFFFFFF for x, y in zip((a, b, c, d), (A, B, C, D))]
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> str:
    """Samba sambaNTPassword value: uppercase hex MD4 of UTF-16LE password."""
    return _md4(password.encode("utf-16-le")).hex().upper()


# --------------------------------------------------------------------------- #
# Salted hash for LDAP simple binds (and bind service accounts)
# --------------------------------------------------------------------------- #
def hash_password(password, salt=None, iterations=600_000):
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def check_password(password, stored):
    try:
        _, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, AttributeError):
        return False


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #
def policy_errors(password, policy, uid="", display_name=""):
    errs = []
    if len(password) < policy.get("min_length", 12):
        errs.append(f"must be at least {policy.get('min_length', 12)} characters")
    if len(password) > policy.get("max_length", 128):
        errs.append(f"must be at most {policy.get('max_length', 128)} characters")
    classes = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                   any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if classes < policy.get("min_character_classes", 3):
        errs.append(f"must use at least {policy.get('min_character_classes', 3)} of: "
                    "lowercase, uppercase, digits, symbols")
    low = password.lower()
    tokens = [uid] + (display_name or "").split()
    if any(t and len(t) >= 3 and t.lower() in low for t in tokens):
        errs.append("must not contain your username or name")
    return errs


# --------------------------------------------------------------------------- #
# At-rest encryption for NT hashes (they are password-equivalent)
# --------------------------------------------------------------------------- #
class Vault:
    def __init__(self, key: str):
        self.f = Fernet(key.encode() if isinstance(key, str) else key)

    @staticmethod
    def generate_key():
        return Fernet.generate_key().decode()

    def seal(self, s: str) -> str:
        return self.f.encrypt(s.encode()).decode()

    def open(self, token: str) -> str:
        try:
            return self.f.decrypt(token.encode()).decode()
        except InvalidToken as e:
            raise RuntimeError("cannot decrypt stored secret: wrong ENTRALDAP key?") from e
