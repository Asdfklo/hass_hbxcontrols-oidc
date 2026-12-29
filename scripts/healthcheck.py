#!/usr/bin/env python3
"""Read-only weekly health check for the HBX OIDC fork.

Verifies, without changing anything on the HBX side:
 1. Keycloak OIDC discovery document shape (issuer/endpoints).
 2. Authorization endpoint still accepts client_id=mobile + app redirect.
 3. Stored refresh token still exchanges (rotated token persisted, 0600).
 4. api.sensorlinx.co account/me, buildings, devices return 200 with
    expected schema keys (THM rmT present).

Refresh token lives at ~/.config/hbx-oidc/refresh_token (never in repo).
Exit 0 = healthy, 1 = failure with reason on stdout.
"""
import json
import os
import pathlib
import subprocess
import sys
import urllib.parse

TOKEN_FILE = pathlib.Path.home() / ".config/hbx-oidc/refresh_token"
ISSUER = "https://id.sensorlinx.co/realms/sensorlinx"
API = "https://api.sensorlinx.co"


def curl(args, data=None):
    cmd = ["curl", "-s", "-w", "\n%{http_code}", "--max-time", "30"] + args
    r = subprocess.run(cmd, input=data, capture_output=True, text=True)
    body, _, code = r.stdout.rpartition("\n")
    return int(code or 0), body


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def main():
    # 1. Discovery
    code, body = curl([f"{ISSUER}/.well-known/openid-configuration"])
    if code != 200:
        fail(f"discovery HTTP {code}")
    disc = json.loads(body)
    for key in ("issuer", "authorization_endpoint", "token_endpoint"):
        if key not in disc:
            fail(f"discovery missing {key}")
    print("discovery ok")

    # 2. Auth endpoint accepts our parameters (login page, no redirect follow)
    q = urllib.parse.urlencode({
        "client_id": "mobile",
        "redirect_uri": "com.hbxcontrols.sensorlinx://oauth/callback",
        "response_type": "code",
        "scope": "openid profile email offline_access",
        "state": "healthcheck",
        "code_challenge_method": "S256",
        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    })
    code, body = curl([f"{disc['authorization_endpoint']}?{q}"])
    if code != 200:
        fail(f"auth endpoint HTTP {code} (client/redirect may have changed)")
    print("auth endpoint ok")

    # 3. Refresh token exchange
    if not TOKEN_FILE.exists():
        fail(f"no refresh token at {TOKEN_FILE} (needs re-login)")
    refresh = TOKEN_FILE.read_text().strip()
    data = urllib.parse.urlencode({
        "grant_type": "refresh_token",
        "client_id": "mobile",
        "refresh_token": refresh,
    })
    code, body = curl(
        ["-X", "POST", disc["token_endpoint"],
         "-H", "Content-Type: application/x-www-form-urlencoded", "-d", data]
    )
    if code != 200:
        fail(f"token refresh HTTP {code}: {body[:200]}")
    tok = json.loads(body)
    if "access_token" not in tok:
        fail(f"token response missing access_token: {sorted(tok)}")
    if tok.get("refresh_token") and tok["refresh_token"] != refresh:
        TOKEN_FILE.write_text(tok["refresh_token"])
        os.chmod(TOKEN_FILE, 0o600)
    print("token refresh ok")

    # 4. Read-only API checks
    auth = ["-H", f"Authorization: Bearer {tok['access_token']}"]
    code, body = curl(auth + [f"{API}/account/me"])
    if code != 200:
        fail(f"account/me HTTP {code}")
    code, body = curl(auth + [f"{API}/buildings"])
    if code != 200:
        fail(f"buildings HTTP {code}: {body[:200]}")
    buildings = json.loads(body)
    buildings = buildings if isinstance(buildings, list) else buildings.get("buildings", [])
    if not buildings:
        fail("buildings list empty")
    total_devices = 0
    thm_with_rmt = 0
    for b in buildings:
        bid = b.get("_id") or b.get("id")
        code, body = curl(auth + [f"{API}/buildings/{bid}/devices"])
        if code != 200:
            fail(f"devices HTTP {code} for building {bid}")
        devices = json.loads(body)
        devices = devices if isinstance(devices, list) else devices.get("devices", [])
        total_devices += len(devices)
        thm_with_rmt += sum(1 for d in devices if "rmT" in d)
    if total_devices == 0:
        fail("no devices returned")
    if thm_with_rmt == 0:
        fail("no device carries rmT (schema may have changed)")
    print(f"api ok: {len(buildings)} building(s), {total_devices} device(s), "
          f"{thm_with_rmt} with rmT")
    print("HEALTHY")


if __name__ == "__main__":
    main()
