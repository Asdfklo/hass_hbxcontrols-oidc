# Changelog

## v1.1.0 — 2026-12-29

- **Email/password sign-in is now the primary login.** HA drives HBX's
  Keycloak login form server-side (authorization-code + PKCE underneath),
  so there's no more copying the `com.hbxcontrols.sensorlinx://` callback
  URL out of a browser error page. The password is sent only to
  `id.sensorlinx.co` over TLS and is never stored or logged; only the
  refresh token is kept, as before.
- Paste-callback flow kept as an **advanced fallback** (e.g. MFA or
  required actions on the account), in both setup and reauth.
- 8 new unit tests for the form-login path (30 total).

## v1.0.0 — 2026-12-29

First release of the OIDC fork of
[sslivins/hass_hbxcontrols](https://github.com/sslivins/hass_hbxcontrols)
v2.7.0 (MIT).

### Why

HBX migrated SensorLinx authentication to Keycloak
(`https://id.sensorlinx.co`, realm `sensorlinx`). For migrated accounts the
legacy `POST https://mobile.sensorlinx.co/account/login` endpoint returns
HTTP 500, so upstream username/password login no longer works at all. The
device API also moved to `https://api.sensorlinx.co` (same paths/schema;
new tokens are rejected by the old host).

### What's in this release

- **OIDC login** — Keycloak authorization-code + PKCE (S256), public client
  `mobile`, scope `openid profile email offline_access`. HA config flow
  shows a sign-in URL; paste back the
  `com.hbxcontrols.sensorlinx://oauth/callback?code=...` URL (or bare code).
  State is validated.
- **Refresh-token-only storage** — no password stored. Refresh tokens
  rotate on every use and are persisted back to the config entry.
  `invalid_grant` triggers HA reauth (repeat the OIDC flow).
- **Token manager** — refreshes before expiry (60 s skew), retries a
  request exactly once on HTTP 401 after a forced refresh.
- **API base** `https://api.sensorlinx.co` with bearer auth.
- **Vendored client** — patched `pysensorlinx` 0.5.6 under
  `custom_components/hbx_controls/vendor/` (MIT license/attribution kept);
  `glom` is the only manifest requirement.
- **Entity logic unchanged** from upstream v2.7.0 (climate, sensor,
  switch, number, select, binary_sensor, water_heater, weather).
- **Migration** — upstream v1 config entries (username/password) migrate
  to v2: credentials dropped, reauth prompted. Entity/device IDs carry
  over.
- **Tests** — 22 unit tests (PKCE, callback parsing, token exchange/
  refresh, rotation, 401 retry) plus `scripts/healthcheck.py`, a
  read-only end-to-end check (discovery → auth endpoint → token refresh →
  buildings/devices).

### Install

HACS → ⋮ → Custom repositories →
`https://github.com/Asdfklo/hass_hbxcontrols-oidc`, type **Integration** →
Download → restart HA → Add Integration → **HBX Controls (OIDC fork)**.

### Notes

- Verified live 2026-12-29 against a ZON-0600 + 3× THM-0600 system.
- Refresh token is stored in HA's `.storage` (plaintext JSON, like all
  HA config entries). Revoke by signing out / changing the SensorLinx
  password.
- If HBX is migrating accounts gradually, legacy login may still work
  for some users upstream; this fork targets migrated accounts.
