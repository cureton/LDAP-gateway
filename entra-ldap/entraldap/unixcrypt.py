"""crypt(3) password hashes, as in /etc/shadow, through the system's libcrypt.

Python 3.13 dropped its crypt module. libxcrypt (libcrypt.so.1, which every
Debian system has) checks and makes every hash /etc/shadow can hold:
yescrypt ($y$, Debian's default since 11), SHA-512 ($6$), SHA-256 ($5$),
bcrypt ($2b$), MD5 ($1$) and old DES. These hashes are kept only for the
move from NIS: see the `shadow` settings.
"""
import ctypes
import ctypes.util
import hmac
import threading

_DATA_SIZE = 32768        # sizeof(struct crypt_data) in libxcrypt
METHODS = {"sha512": b"$6$", "yescrypt": b"$y$"}

_lib = None
_lock = threading.Lock()


def _libcrypt():
    global _lib
    with _lock:
        if _lib is None:
            lib = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1")
            lib.crypt_rn.restype = ctypes.c_char_p
            lib.crypt_rn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int]
            lib.crypt_gensalt_rn.restype = ctypes.c_char_p
            lib.crypt_gensalt_rn.argtypes = [ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_int,
                                             ctypes.c_char_p, ctypes.c_int]
            _lib = lib
    return _lib


def _crypt(password, setting):
    """crypt(3) of password with setting (a salt or a whole hash); None if libcrypt refuses."""
    buf = ctypes.create_string_buffer(_DATA_SIZE)  # one per call: thread-safe
    out = _libcrypt().crypt_rn(password.encode("utf-8"), setting.encode("ascii"), buf, _DATA_SIZE)
    if not out or out.startswith(b"*"):  # "*0"/"*1": libxcrypt's failure tokens
        return None
    return out.decode("ascii")


def usable(hash_):
    """True if hash_ is a password hash libcrypt can check (not '*', '!', 'x' or a locked '!...')."""
    if not hash_ or hash_ == "x" or hash_[0] in "*!" or ":" in hash_:
        return False
    try:
        out = _crypt("probe", hash_)
    except UnicodeEncodeError:
        return False
    # libcrypt reads any string as at least a DES salt: a real hash gives back
    # one of its own shape, with the same method and salt.
    if out is None or len(out) != len(hash_):
        return False
    if "$" in hash_:
        return out.rsplit("$", 1)[0] == hash_.rsplit("$", 1)[0]
    return out[:2] == hash_[:2]


def verify(password, hash_):
    """True if password matches the crypt hash."""
    if not usable(hash_):
        return False
    got = _crypt(password, hash_)
    return got is not None and hmac.compare_digest(got, hash_)


def new_hash(password, method="sha512"):
    """A fresh crypt hash of password: sha512 ($6$, read by every Linux) or yescrypt ($y$)."""
    if method not in METHODS:
        raise ValueError(f"shadow.hash_method must be one of {sorted(METHODS)}, not {method!r}")
    out = ctypes.create_string_buffer(256)
    salt = _libcrypt().crypt_gensalt_rn(METHODS[method], 0, None, 0, out, 256)
    if not salt:
        raise OSError(f"libcrypt can't make a {method} salt")
    h = _crypt(password, salt.decode("ascii"))
    if h is None:
        raise OSError(f"libcrypt can't make a {method} hash")
    return h


def for_new_password(shadow_cfg, had_hash, password):
    """The crypt hash to keep with a newly set password, or None (then the old one goes).

    While the move from NIS lasts (shadow.enabled), an account that had a
    crypt hash gets a fresh one, so NIS logins follow the new password; with
    shadow.all_users, every account does.
    """
    if not shadow_cfg["enabled"] or not (had_hash or shadow_cfg["all_users"]):
        return None
    return new_hash(password, shadow_cfg["hash_method"])
