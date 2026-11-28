# TrustPort Identity Python SDK

Official Python SDK for integrating **TrustPort Identity** into Python applications (FastAPI, Flask, Django, CLI tools, and backend services) using OAuth 2.0, OpenID Connect (OIDC), and PKCE with zero mandatory third-party runtime dependencies.

## Requirements

- Python `3.10` or later
- A TrustPort Identity application (`client_id`, `redirect_uri`, and `client_secret` for confidential server-side apps)

## Installation

```bash
pip install trustportidentity-identity
```

Or install directly from GitHub:

```bash
pip install "git+https://github.com/trustportidentity/identity-python.git@v1.0.0"
```

## Quick Start

### 1. Initialize the Client

```python
import os
from trustportidentity_identity import TrustPortIdentityClient

client = TrustPortIdentityClient(
    issuer=os.environ["TRUSTPORT_ISSUER"],          # e.g. "https://id.trustportidentity.com"
    client_id=os.environ["TRUSTPORT_CLIENT_ID"],
    client_secret=os.environ.get("TRUSTPORT_CLIENT_SECRET", ""),
    redirect_uri="https://app.example.com/auth/callback",
    scopes=["openid", "profile", "email"],
)
```

### 2. Start Sign-In (Authorization Code + PKCE)

```python
from trustportidentity_identity import generate_pkce, generate_state, generate_nonce

pkce = generate_pkce()
state = generate_state()
nonce = generate_nonce()

# Persist state, nonce, and pkce["code_verifier"] in the user's server-side session
auth_url = client.build_authorization_url(
    state=state,
    nonce=nonce,
    code_challenge=pkce["code_challenge"],
)
```

### 3. Handle Callback & Exchange Code

```python
# Verify state and issuer from the callback query parameters
code = client.verify_callback(callback_params, expected_state=expected_state)

# Exchange the authorization code for tokens
tokens = client.exchange_code(
    code=code,
    code_verifier=code_verifier,
)

# Fetch authenticated user profile claims
user_info = client.get_userinfo(tokens["access_token"])
print(user_info["sub"], user_info.get("email"))
```

## Available Methods

| Method | Description |
| :--- | :--- |
| `generate_pkce()` | Generates a `code_verifier`, `S256` `code_challenge`, and `method`. |
| `generate_state()` / `generate_nonce()` | Generates cryptographically random `state` and `nonce` values. |
| `discover()` | Fetches `/.well-known/openid-configuration` metadata. |
| `build_authorization_url(...)` | Builds the `/oauth/authorize` redirect URL with `state`, `nonce`, `code_challenge`, and `prompt`. |
| `verify_callback(params, expected_state="")` | Validates `state`, `iss`, and error parameters, returning the authorization `code`. |
| `exchange_code(code, code_verifier="", redirect_uri="")` | Exchanges an authorization code for access, refresh, and ID tokens. |
| `get_userinfo(access_token)` | Fetches authenticated user claims using an access token. |

## Configuration Options

| Parameter | Required | Description |
| :--- | :--- | :--- |
| `issuer` | Yes | Base URL of your TrustPort Identity tenant. |
| `client_id` | Yes | OAuth 2.0 client identifier. |
| `client_secret` | No | Client secret for confidential server-side apps. Leave empty for public PKCE clients. |
| `redirect_uri` | No | Default callback URL registered in TrustPort Identity. |
| `scopes` | No | Defaults to `["openid", "profile", "email"]`. |
| `timeout` | No | HTTP request timeout in seconds (default: `15.0`). |

## Error Handling

OAuth provider errors raise `TrustPortOAuthError` with `.code`, `.description`, and `.status_code` attributes:

```python
from trustportidentity_identity import TrustPortOAuthError

try:
    code = client.verify_callback(params, expected_state=expected_state)
except TrustPortOAuthError as exc:
    print(f"OAuth error {exc.code}: {exc.description}")
```

## Security Best Practices

- Load `TRUSTPORT_CLIENT_SECRET` from environment variables or a secret manager; never hardcode credentials or ship them to browser/mobile clients.
- Always generate a fresh `state`, `nonce`, and PKCE pair per login attempt and bind them to the user's session.
- Always call `verify_callback()` before `exchange_code()` to enforce `state` and `iss` validation.
