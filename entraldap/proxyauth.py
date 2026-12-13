"""Who is signed in, as Apache's mod_auth_openidc says.

Apache signs the user in with Entra and checks the ID token (signature,
issuer, audience, expiry, nonce). With `OIDCPassIDTokenAs payload` it has the
token's claims as JSON, which it passes to the portal in CLAIMS_HEADER.

It also sends SECRET_HEADER, a secret shared only between Apache and the
portal. The portal listens on 127.0.0.1, so any local process could connect
to it and send a claims header of its own; without the secret it can't.
"""
import hmac
import json

from .store import norm_guid

CLAIMS_HEADER = "X-EntraLDAP-Claims"
SECRET_HEADER = "X-EntraLDAP-Proxy-Secret"


def proxy_trusted(sent, secret):
    """True if the request carries the secret only Apache knows."""
    if not sent or not secret:
        return False
    return hmac.compare_digest(sent.encode("latin-1", "replace"), secret.encode())


def parse_claims(raw, tenants):
    """The ID token claims Apache passed on, checked for what the portal needs.

    `raw` is the header as WSGI gives it: the bytes Apache sent, decoded as
    Latin-1. The JSON itself is UTF-8, so names like "Ångström" are re-decoded.
    Raises ValueError if the claims are missing, unreadable or from a tenant
    this directory doesn't serve.
    """
    if not raw or raw == "(null)":
        raise ValueError("the web server passed on no sign-in")
    try:
        claims = json.loads(raw.encode("latin-1").decode("utf-8"))
    except (UnicodeError, ValueError) as e:
        raise ValueError(f"the sign-in claims can't be read: {e}") from None
    if not isinstance(claims, dict):
        raise ValueError("the sign-in claims aren't a JSON object")
    try:
        tid, oid = norm_guid(claims["tid"]), norm_guid(claims["oid"])
        iat = int(claims["iat"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("the ID token lacks a valid tid, oid or iat claim") from None
    if tid not in tenants:
        raise ValueError(f"tenant {tid} is not configured for this directory")
    roles = claims.get("roles") or []
    if isinstance(roles, str):  # a single role, or a delimited list
        roles = [r.strip() for r in roles.split(",") if r.strip()]
    if not isinstance(roles, list):
        roles = []
    return {"tid": tid, "oid": oid, "iat": iat, "roles": [str(r) for r in roles],
            "name": str(claims.get("name") or claims.get("preferred_username") or "")}
