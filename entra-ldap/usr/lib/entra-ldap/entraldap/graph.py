"""Minimal Microsoft Graph client (client-credentials flow, stdlib only).

Requires an app registration in each tenant with the *application* permission
User.Read.All (admin consented).
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request

USER_FIELDS = ("id,displayName,userPrincipalName,givenName,surname,mail,accountEnabled,"
               "onPremisesSamAccountName,userType")


class GraphError(Exception):
    pass


class GraphClient:
    def __init__(self, tenant_id, client_id, client_secret,
                 authority="https://login.microsoftonline.com",
                 graph_url="https://graph.microsoft.com", timeout=30):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.authority = authority.rstrip("/")
        self.graph_url = graph_url.rstrip("/")
        self.timeout = timeout
        self._token = None
        self._token_exp = 0

    def _request(self, url, data=None, headers=None, retries=4):
        body = urllib.parse.urlencode(data).encode() if data else None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=body, headers=headers or {})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                # Graph throttles with 429/503 + Retry-After.
                if e.code in (429, 503, 504) and attempt < retries:
                    time.sleep(min(int(e.headers.get("Retry-After", 2 ** attempt)), 60))
                    continue
                detail = e.read().decode(errors="replace")[:300]
                raise GraphError(f"HTTP {e.code} from {url.split('?')[0]}: {detail}") from e
            except urllib.error.URLError as e:
                if attempt < retries:
                    time.sleep(2 ** attempt)
                    continue
                raise GraphError(f"cannot reach {url.split('?')[0]}: {e.reason}") from e

    def token(self):
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        if not self.client_secret:
            raise GraphError(f"no client secret for tenant {self.tenant_id}: its client_secret_env isn't set "
                             "(on Debian it's in /etc/entra-ldap/web.env, which only root can read)")
        r = self._request(
            f"{self.authority}/{self.tenant_id}/oauth2/v2.0/token",
            data={"grant_type": "client_credentials",
                  "client_id": self.client_id,
                  "client_secret": self.client_secret,
                  "scope": f"{self.graph_url}/.default"})
        self._token = r["access_token"]
        self._token_exp = time.time() + int(r.get("expires_in", 3600))
        return self._token

    def list_users(self):
        """Full listing of users in the tenant, following @odata.nextLink."""
        url = f"{self.graph_url}/v1.0/users?$select={USER_FIELDS}&$top=999"
        users = []
        while url:
            page = self._request(url, headers={"Authorization": f"Bearer {self.token()}",
                                               "Accept": "application/json"})
            users.extend(page.get("value", []))
            url = page.get("@odata.nextLink")
        return users
