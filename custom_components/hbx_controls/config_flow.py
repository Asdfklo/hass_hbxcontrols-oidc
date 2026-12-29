"""Config flow for HBX Controls integration (OIDC fork).

Fork change: username/password login is replaced with Keycloak OIDC
authorization-code + PKCE. HBX only registered the app custom-scheme
redirect (``com.hbxcontrols.sensorlinx://oauth/callback``), so the flow
shows an authorization URL, the user signs in in a browser, then pastes
the resulting callback URL (or bare code) back into HA. Only the refresh
token is stored; no password ever touches HA.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.data_entry_flow import FlowResult
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import (
    CONF_ACCOUNT_EMAIL,
    CONF_REFRESH_TOKEN,
    CONF_SCAN_INTERVAL,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    ERROR_AUTH_FAILED,
    ERROR_CANNOT_CONNECT,
    ERROR_INVALID_CALLBACK,
    ERROR_UNKNOWN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
)
from .oidc import (
    InvalidCallbackError,
    OIDCClient,
    TokenExchangeError,
    TokenManager,
    build_authorization_url,
    generate_pkce_pair,
    generate_state,
    parse_callback,
)
from .vendor.pysensorlinx import Sensorlinx

_LOGGER = logging.getLogger(__name__)

CONF_CALLBACK = "callback"
CONF_AUTH_URL = "auth_url"


class ConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for HBX Controls."""

    VERSION = 2

    def __init__(self) -> None:
        """Initialize the config flow."""
        self._reauth_entry: config_entries.ConfigEntry | None = None
        self._code_verifier: str | None = None
        self._state: str | None = None
        self._auth_url: str | None = None

    def _begin_oidc(self) -> None:
        """Generate fresh PKCE/state and the authorization URL."""
        self._code_verifier, challenge = generate_pkce_pair()
        self._state = generate_state()
        self._auth_url = build_authorization_url(challenge, self._state)

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """First step: show the SensorLinx sign-in URL."""
        if self._auth_url is None:
            self._begin_oidc()
        if user_input is None:
            return self.async_show_form(
                step_id="user",
                data_schema=vol.Schema({}),
                description_placeholders={"auth_url": self._auth_url or ""},
            )
        return await self.async_step_callback()

    async def async_step_callback(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Second step: paste the callback URL / code and exchange it."""
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                info = await self._exchange_and_validate(
                    user_input.get(CONF_CALLBACK, "")
                )
            except InvalidCallbackError:
                errors["base"] = ERROR_INVALID_CALLBACK
            except CannotConnect:
                errors["base"] = ERROR_CANNOT_CONNECT
            except InvalidAuth:
                errors["base"] = ERROR_AUTH_FAILED
            except Exception:  # pylint: disable=broad-except
                _LOGGER.exception("Unexpected exception during OIDC setup")
                errors["base"] = ERROR_UNKNOWN
            else:
                if self._reauth_entry is not None:
                    data = {
                        **self._reauth_entry.data,
                        CONF_REFRESH_TOKEN: info[CONF_REFRESH_TOKEN],
                    }
                    if info.get(CONF_ACCOUNT_EMAIL):
                        data[CONF_ACCOUNT_EMAIL] = info[CONF_ACCOUNT_EMAIL]
                    self.hass.config_entries.async_update_entry(
                        self._reauth_entry, data=data
                    )
                    await self.hass.config_entries.async_reload(
                        self._reauth_entry.entry_id
                    )
                    return self.async_abort(reason="reauth_successful")

                await self.async_set_unique_id(info["unique_id"])
                self._abort_if_unique_id_configured()
                data = {CONF_REFRESH_TOKEN: info[CONF_REFRESH_TOKEN]}
                if info.get(CONF_ACCOUNT_EMAIL):
                    data[CONF_ACCOUNT_EMAIL] = info[CONF_ACCOUNT_EMAIL]
                return self.async_create_entry(
                    title=info["title"],
                    data=data,
                    options={CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL},
                )

        return self.async_show_form(
            step_id="callback",
            data_schema=vol.Schema({vol.Required(CONF_CALLBACK): str}),
            errors=errors,
            description_placeholders={"auth_url": self._auth_url or ""},
        )

    async def _exchange_and_validate(self, callback_input: str) -> dict[str, Any]:
        """Parse callback, exchange code, confirm API access via profile."""
        if self._code_verifier is None:
            self._begin_oidc()
        code = parse_callback(callback_input, self._state)

        session = async_get_clientsession(self.hass)
        client = OIDCClient(session)
        try:
            tokens = await client.exchange_code(code, self._code_verifier or "")
        except TokenExchangeError as exc:
            _LOGGER.error("SensorLinx code exchange failed: %s", exc)
            if exc.is_invalid_grant:
                # Expired/reused code or verifier mismatch: regenerate so
                # the retry uses a fresh authorization URL.
                self._begin_oidc()
                raise InvalidAuth(str(exc)) from exc
            raise CannotConnect(str(exc)) from exc
        except Exception as exc:  # network etc.
            raise CannotConnect(str(exc)) from exc

        # Confirm the token works against the device API and learn the
        # account identity for the entry title/unique id.
        manager = TokenManager(client=client, refresh_token=tokens.refresh_token)
        manager.adopt(tokens)
        api = Sensorlinx(token_manager=manager, session=session)
        try:
            profile = await api.get_profile()
        except Exception as exc:
            raise CannotConnect(str(exc)) from exc
        if not profile:
            raise CannotConnect("SensorLinx profile fetch returned nothing")

        email = (
            profile.get("email")
            or profile.get("username")
            or profile.get("name")
            or ""
        )
        unique_id = str(profile.get("_id") or profile.get("id") or email or DOMAIN)
        title = f"HBX Controls ({email})" if email else "HBX Controls"
        return {
            "title": title,
            "unique_id": unique_id,
            CONF_REFRESH_TOKEN: manager.refresh_token,
            CONF_ACCOUNT_EMAIL: email,
        }

    @staticmethod
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> OptionsFlowHandler:
        """Get the options flow for this handler."""
        return OptionsFlowHandler(config_entry)

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> FlowResult:
        """Handle reauth when the refresh token dies."""
        self._reauth_entry = self.hass.config_entries.async_get_entry(
            self.context["entry_id"]
        )
        self._begin_oidc()
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Show sign-in URL again, then collect the callback."""
        if user_input is None:
            return self.async_show_form(
                step_id="reauth_confirm",
                data_schema=vol.Schema({}),
                description_placeholders={"auth_url": self._auth_url or ""},
            )
        return await self.async_step_callback()


class OptionsFlowHandler(config_entries.OptionsFlow):
    """Options: polling interval only (auth is handled by reauth)."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        self._config_entry = config_entry

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data={
                    CONF_SCAN_INTERVAL: user_input.get(
                        CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
                    )
                },
            )
        current = self._config_entry.options.get(
            CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
        )
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_SCAN_INTERVAL, default=current): vol.All(
                        vol.Coerce(int),
                        vol.Range(min=MIN_SCAN_INTERVAL, max=MAX_SCAN_INTERVAL),
                    )
                }
            ),
        )


class CannotConnect(HomeAssistantError):
    """Error to indicate we cannot connect."""


class InvalidAuth(HomeAssistantError):
    """Error to indicate there is invalid auth."""
