"""Password hashing, NT hash for Samba, policy checks, at-rest encryption."""
import base64
import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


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
# At-rest encryption of stored hashes (NT hashes are password-equivalent)
# --------------------------------------------------------------------------- #
SEALED = "x25519:"  # prefix of a value sealed with the key pair
_NONCE = bytes(12)  # each value has its own key, from a new ephemeral key pair
_INFO = b"entra-ldap sealed value v1"


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode() + b"=" * (-len(s) % 4))


def _raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive(shared: bytes, eph: bytes, recipient: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=eph + recipient, info=_INFO).derive(shared)


class Vault:
    """Seals hashes for storage with a public key; only the private key opens them.

    Each value is sealed to the public key with a new ephemeral X25519 key
    (ECIES: X25519, HKDF-SHA256, ChaCha20-Poly1305). The portal, which only
    stores new passwords, has the public key alone, so it can't read any
    stored hash. The LDAP service and root have the private key.

    legacy_key is the Fernet key that sealed values before 1.9.0: with it,
    those can still be opened, so `entra-ldap rekey` can seal them again.
    """

    def __init__(self, public_key=None, private_key=None, legacy_key=None):
        self._priv = X25519PrivateKey.from_private_bytes(_b64d(private_key)) if private_key else None
        own = self._priv.public_key() if self._priv else None
        self._pub = X25519PublicKey.from_public_bytes(_b64d(public_key)) if public_key else own
        if own and _raw(own) != _raw(self._pub):
            raise ValueError("the public key isn't the private key's")
        self._legacy = Fernet(legacy_key.encode()) if legacy_key else None

    @staticmethod
    def generate_key() -> str:
        """A new private key."""
        return _b64e(X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))

    @staticmethod
    def public_key_of(private_key: str) -> str:
        return _b64e(_raw(X25519PrivateKey.from_private_bytes(_b64d(private_key)).public_key()))

    @property
    def can_open(self) -> bool:
        return self._priv is not None

    @staticmethod
    def is_current(token: str) -> bool:
        """Sealed with the key pair (not with the pre-1.9.0 Fernet key)."""
        return token.startswith(SEALED)

    def seal(self, s: str) -> str:
        if self._pub is None:
            raise RuntimeError("no public key to seal with")
        eph = X25519PrivateKey.generate()
        eph_raw, rcpt = _raw(eph.public_key()), _raw(self._pub)
        key = _derive(eph.exchange(self._pub), eph_raw, rcpt)
        return SEALED + _b64e(eph_raw + ChaCha20Poly1305(key).encrypt(_NONCE, s.encode(), None))

    def open(self, token: str) -> str:
        if self.is_current(token):
            if self._priv is None:
                raise RuntimeError("can't open a stored hash without the private key")
            raw = _b64d(token[len(SEALED):])
            eph_raw, box = raw[:32], raw[32:]
            key = _derive(self._priv.exchange(X25519PublicKey.from_public_bytes(eph_raw)), eph_raw,
                          _raw(self._priv.public_key()))
            try:
                return ChaCha20Poly1305(key).decrypt(_NONCE, box, None).decode()
            except InvalidTag as e:
                raise RuntimeError("can't open a stored hash: wrong private key?") from e
        if self._legacy is None:
            raise RuntimeError("a stored hash is sealed with the old key (ENTRALDAP_KEY): "
                               "set it too and run entra-ldap rekey")
        try:
            return self._legacy.decrypt(token.encode()).decode()
        except InvalidToken as e:
            raise RuntimeError("can't open a stored hash: wrong ENTRALDAP_KEY?") from e
