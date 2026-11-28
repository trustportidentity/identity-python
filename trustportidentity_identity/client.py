import base64
import hashlib
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


class TrustPortOAuthError(Exception):
    def __init__(self, code: str, description: str = "", status_code: int = 400):
        self.code = code
        self.description = description
        self.status_code = status_code
        super().__init__(f"TrustPort OAuth error ({code}): {description}" if description else f"TrustPort OAuth error: {code}")


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_pkce() -> Dict[str, str]:
    verifier = _b64u(secrets.token_bytes(48))
    challenge = _b64u(hashlib.sha256(verifier.encode("ascii")).digest())
    return {"code_verifier": verifier, "code_challenge": challenge, "method": "S256"}


def generate_state() -> str:
    return _b64u(secrets.token_bytes(32))


def generate_nonce() -> str:
    return _b64u(secrets.token_bytes(32))


class TrustPortIdentityClient:
    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str = "",
        redirect_uri: str = "",
        scopes: Optional[List[str]] = None,
        timeout: float = 15.0,
    ):
        self.issuer = issuer.strip().rstrip("/")
        if not self.issuer:
            raise ValueError("issuer is required")
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes or ["openid", "profile", "email"]
        self.timeout = timeout
        self._discovery: Optional[Dict[str, Any]] = None

    def discover(self) -> Dict[str, Any]:
        if self._discovery is not None:
            return self._discovery
        req = urllib.request.Request(
            f"{self.issuer}/.well-known/openid-configuration",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            self._discovery = json.loads(resp.read().decode("utf-8"))
        return self._discovery

    def build_authorization_url(
        self,
        *,
        redirect_uri: str = "",
        scopes: Optional[List[str]] = None,
        state: str = "",
        nonce: str = "",
        code_challenge: str = "",
        prompt: str = "",
    ) -> str:
        target_redirect = redirect_uri or self.redirect_uri
        if not self.client_id:
            raise ValueError("client_id is required")
        if not target_redirect:
            raise ValueError("redirect_uri is required")

        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": target_redirect,
            "scope": " ".join(scopes or self.scopes),
        }
        if state:
            params["state"] = state
        if nonce:
            params["nonce"] = nonce
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        if prompt:
            params["prompt"] = prompt
        return f"{self.issuer}/oauth/authorize?{urllib.parse.urlencode(params)}"

    def verify_callback(self, params: Dict[str, str], expected_state: str = "") -> str:
        if params.get("error"):
            raise TrustPortOAuthError(params["error"], params.get("error_description", ""))
        if expected_state and params.get("state") != expected_state:
            raise ValueError("OAuth state mismatch")
        iss = (params.get("iss") or "").rstrip("/")
        if iss and iss != self.issuer:
            raise ValueError(f"OAuth issuer mix-up detected: got {iss}, expected {self.issuer}")
        code = params.get("code", "")
        if not code:
            raise ValueError("Missing authorization code in callback")
        return code

    def exchange_code(self, code: str, code_verifier: str = "", redirect_uri: str = "") -> Dict[str, Any]:
        disc = self.discover()
        form = {
            "grant_type": "authorization_code",
            "code": code,
        }
        target_redirect = redirect_uri or self.redirect_uri
        if target_redirect:
            form["redirect_uri"] = target_redirect
        if code_verifier:
            form["code_verifier"] = code_verifier

        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if self.client_id and self.client_secret:
            creds = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {creds}"
        elif self.client_id:
            form["client_id"] = self.client_id

        req = urllib.request.Request(
            disc.get("token_endpoint", f"{self.issuer}/oauth/token"),
            data=urllib.parse.urlencode(form).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                err_data = json.loads(body)
                if "error" in err_data:
                    raise TrustPortOAuthError(err_data["error"], err_data.get("error_description", ""), exc.code) from exc
            except json.JSONDecodeError:
                pass
            raise RuntimeError(f"Token exchange failed ({exc.code}): {body}") from exc

    def get_userinfo(self, access_token: str) -> Dict[str, Any]:
        disc = self.discover()
        req = urllib.request.Request(
            disc.get("userinfo_endpoint", f"{self.issuer}/oidc/userinfo"),
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
