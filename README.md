# HBX Controls for Home Assistant — OIDC fork

Fork of [sslivins/hass_hbxcontrols](https://github.com/sslivins/hass_hbxcontrols)
v2.7.0 (MIT) that works with HBX's current SensorLinx authentication.

## Why this fork exists

HBX migrated SensorLinx accounts from the legacy
`POST https://mobile.sensorlinx.co/account/login` endpoint to Keycloak at
`https://id.sensorlinx.co` (realm `sensorlinx`). For migrated accounts the
legacy endpoint returns **HTTP 500**, so upstream `hass_hbxcontrols` /
`pysensorlinx==0.5.6` can no longer log in at all (verified live
2026-12-29). The device API also moved: new tokens are rejected by
`mobile.sensorlinx.co` (401) and accepted at **`https://api.sensorlinx.co`**
with the same paths/schema.

## What changed vs upstream

Entity logic (climate/sensor/switch/number/select/binary_sensor/
water_heater/weather, coordinator polling, optimistic overrides) is
**unchanged**. Changes are confined to auth and plumbing:

| Area | Upstream | This fork |
|---|---|---|
| Login | email/password POST to `mobile.sensorlinx.co/account/login` | Keycloak OIDC authorization-code + PKCE (public client `mobile`, scope `openid profile email offline_access`) |
| Stored credential | username + password in config entry | refresh token only (rotates on every use, persisted back to the entry) |
| API base | `https://mobile.sensorlinx.co` | `https://api.sensorlinx.co` |
| Client library | PyPI pin `pysensorlinx==0.5.6` | vendored under `custom_components/hbx_controls/vendor/pysensorlinx/` (patched auth + host; `glom` is the only manifest requirement) |
| Config flow | username/password form | email/password form login (primary) or sign-in URL → paste callback URL/code (fallback) |
| Reauth | re-enter password | repeat sign-in (either method) |
| Options | credentials + scan interval | scan interval only |

Why vendored instead of a PyPI pin: the fix lives in the client (auth +
host), upstream PyPI still ships the broken legacy login, and this fork shouldn't depend on a package version that can't authenticate.
Vendoring keeps the whole fix in one repo with no external pin to break.
The vendored copy keeps its MIT LICENSE and attribution; fork changes are
marked in its module docstring and in `Sensorlinx` class docstring.

New code: `custom_components/hbx_controls/oidc.py` — PKCE generation,
authorization URL, callback parsing, token exchange/refresh, and a
`TokenManager` that refreshes before expiry (60 s skew), persists rotated
refresh tokens, and retries a request exactly once on HTTP 401 after a
forced refresh. It has no HA/aiohttp imports and is unit-tested standalone
(`tests/test_oidc.py`, 30 tests, stdlib unittest with mocked HTTP).

Existing upstream config entries (v1, username/password) migrate to v2:
credentials are dropped and HA prompts reauth, which runs the OIDC flow.

## Install

### Via HACS (recommended)

1. HACS (or **Settings → Marketplace** on HA 2026.11+) → ⋮ →
   **Custom repositories** → add
   `https://github.com/Asdfklo/hass_hbxcontrols-oidc`, type
   **Integration**.
2. Search for **HBX Controls**, **Download**, restart Home Assistant.
   If upstream HBX Controls is already installed via HACS, remove it
   first — same domain (`hbx_controls`), only one can load. Existing
   entities/devices keep their IDs.
3. Continue at step 3 below.

### Manual

1. Copy `custom_components/hbx_controls/` into your HA config directory
   (`<config>/custom_components/hbx_controls/`). If upstream HBX Controls
   is installed via HACS, remove/disable it first — same domain
   (`hbx_controls`), so only one can load. Existing entities/devices keep
   their IDs.
2. Restart Home Assistant.
3. **Settings → Devices & Services → Add Integration → HBX Controls
   (OIDC fork)**. (Or, with a migrated entry, click **Reauthenticate**.)
4. Choose **Sign in with email and password** and enter your SensorLinx
   credentials. HA signs in to HBX's Keycloak server
   (`id.sensorlinx.co`) for you — the password is sent only there, over
   TLS, and is **not stored**; only a refresh token is kept. Done.
5. Entities appear after the first poll (default 5 min interval;
   adjustable in the integration options).

### Fallback: paste callback URL

If form sign-in is blocked (e.g. MFA or a required action on your
account), choose **Paste callback URL (advanced)** instead:

1. Open the shown sign-in URL in a **desktop browser** and sign in.
2. The browser tries to open
   `com.hbxcontrols.sensorlinx://oauth/callback?code=...&state=...` and
   fails / prompts to open an app — expected, HBX only registered that
   custom-scheme redirect. Copy the full failed URL:
   - If the address bar shows it, copy from there.
   - Chrome: DevTools (⌥⌘I) → Network → **Preserve log** *before*
     signing in → the `login-actions/authenticate` response's
     **Location** header is the callback URL.
   - Or paste just the `code=` value.
3. Paste it into HA. Codes are one-time and expire quickly; if HA says
   the code was rejected, it generates a fresh sign-in URL — redo.

## Siri via HomeKit Bridge

1. **Settings → Devices & Services → Add Integration → HomeKit Bridge**
   (or edit your existing bridge) and include the THM-0600 **climate**
   entities. Give each thermostat a distinct, speakable name in HA first
   (e.g. "Main Floor Thermostat") — Siri uses the HomeKit accessory name.
2. Pair the bridge in the Apple Home app if not already paired.
3. "Hey Siri, set the main floor thermostat to 22 degrees" /
   "turn up the temperature" now drives the HA climate entity, which
   writes the THM setpoint through the SensorLinx cloud. Expect cloud
   latency: the write lands immediately, HA confirms on the next poll.

Notes: setpoints are stored on-device in whole °F (1 °F steps) even if
HA displays °C. The THM's on-device schedule may override an HA setpoint
at the next schedule period unless schedule/away handling is configured
in the integration entities.

## Security notes

- **No password is stored.** With the email/password method, HA sends
  your credentials once, over TLS, to HBX's sign-in server
  (`id.sensorlinx.co`) to complete the Keycloak login form, then drops
  them; only the refresh token is kept. If you'd rather HA never see
  your password, use the paste-callback fallback — sign-in then happens
  entirely in your browser.
- The **refresh token is stored in the HA config entry**
  (`.storage/core.config_entries`, plaintext JSON like all HA config
  entries). Anyone with that file + network access can mint access tokens
  until the session is revoked. Protect HA backups accordingly.
- Refresh tokens **rotate on every use**; the integration persists each
  rotation immediately. If HA is restored from an old backup, the stored
  refresh token may already be spent — HA will prompt reauth.
- Revoke access anytime: sign out all sessions in the SensorLinx app /
  change your SensorLinx password, or delete the HA integration entry.
  A revoked token surfaces as a reauth prompt, not a silent failure.
- Access tokens live 300 s. The integration refreshes proactively and
  retries once on 401.

## Tests

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall custom_components
```

## Repository

Private repo: `https://github.com/Asdfklo/hass_hbxcontrols-oidc`

Push (fish-safe):

```fish
cd ~/workspace/hbx-oidc-fork
git remote add origin git@github.com:Asdfklo/hass_hbxcontrols-oidc.git
env GIT_SSH_COMMAND="ssh -F /home/hatch/.ssh/config" git push -u origin main
```

## Attribution

Upstream integration and `pysensorlinx` © Stefan Slivinski (sslivins),
MIT licensed — see `LICENSE` and
`custom_components/hbx_controls/vendor/pysensorlinx/LICENSE`.
This fork is unofficial and not affiliated with HBX Controls.
