"""Config flow for HBX Controls integration (OIDC fork).

HBX auth is Keycloak OIDC authorization-code + PKCE; the only registered
redirect is the app custom scheme, and the device/password grants are
disabled. Primary login: the user enters email + password in HA and the
integration drives Keycloak's HTML login form server-side, capturing the
authorization code from the redirect. The password is used transiently
for that one POST to id.sensorlinx.co — never stored, never logged.
Fallback: show the authorization URL and let the user paste the callback
URL/code back (e.g. when MFA or a required action blocks form login).
Either way only the refresh token is stored.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import aiohttp
import voluptuous as vol

from homeassistant import config_entries
from homeassistant.data_entry_flow import FlowResult
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import selector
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
    InvalidCredentialsError,
    LoginFlowError,
    OIDCClient,
    TokenExchangeError,
    TokenManager,
    build_authorization_url,
    generate_pkce_pair,
    generate_state,
    login_with_password,
    parse_callback,
)
from .vendor.pysensorlinx import Sensorlinx

_LOGGER = logging.getLogger(__name__)

CONF_CALLBACK = "callback"
CONF_AUTH_URL = "auth_url"
CONF_USERNAME = "username"
CONF_PASSWORD = "password"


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
        """First step: choose sign-in method (credentials default)."""
        if self._auth_url is None:
            self._begin_oidc()
        return self.async_show_menu(
            step_id="user",
            menu_options=["credentials", "callback"],
        )

    async def async_step_credentials(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Primary login: email + password, driven server-side.

        The password is passed straight to the Keycloak form POST and
        then dropped; it is never stored in the entry or logged.
        """
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                info = await self._login_and_validate(
                    user_input.get(CONF_USERNAME, "").strip(),
                    user_input.get(CONF_PASSWORD, ""),
                )
            except InvalidCredentialsError:
                errors["base"] = "invalid_auth"
            except LoginFlowFailed:
                errors["base"] = "login_flow_failed"
            except CannotConnect:
                errors["base"] = ERROR_CANNOT_CONNECT
            except InvalidAuth:
                errors["base"] = ERROR_AUTH_FAILED
            except Exception:  # pylint: disable=broad-except
                _LOGGER.exception("Unexpected exception during credential login")
                errors["base"] = ERROR_UNKNOWN
            else:
                return await self._async_finish(info)

        return self.async_show_form(
            step_id="credentials",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_USERNAME): selector.TextSelector(
                        selector.TextSelectorConfig(
                            type=selector.TextSelectorType.EMAIL
                        )
                    ),
                    vol.Required(CONF_PASSWORD): selector.TextSelector(
                        selector.TextSelectorConfig(
                            type=selector.TextSelectorType.PASSWORD
                        )
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_callback(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Fallback login: paste the callback URL / code and exchange it."""
        if self._auth_url is None:
            self._begin_oidc()
        errors: dict[str, str] = {}
        if user_input is not None and user_input.get(CONF_CALLBACK):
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
                return await self._async_finish(info)

        return self.async_show_form(
            step_id="callback",
            data_schema=vol.Schema({vol.Required(CONF_CALLBACK): str}),
            errors=errors,
            description_placeholders={"auth_url": self._auth_url or ""},
        )

    async def _async_finish(self, info: dict[str, Any]) -> FlowResult:
        """Create/update the config entry from validated login info."""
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

    async def _login_and_validate(
        self, username: str, password: str
    ) -> dict[str, Any]:
        """Form-login with credentials, exchange code, validate profile."""
        self._code_verifier, challenge = generate_pkce_pair()
        self._state = generate_state()
        self._auth_url = build_authorization_url(challenge, self._state)

        # Dedicated session so Keycloak cookies don't leak into HA's
        # shared session (and vice versa).
        async with aiohttp.ClientSession(
            cookie_jar=aiohttp.CookieJar()
        ) as session:
            try:
                code = await login_with_password(
                    session, username, password, challenge, self._state
                )
            except InvalidCredentialsError:
                raise
            except LoginFlowError as exc:
                _LOGGER.warning("SensorLinx form login failed: %s", exc)
                raise LoginFlowFailed(str(exc)) from exc
            except Exception as exc:  # network etc.
                raise CannotConnect(str(exc)) from exc
            finally:
                password = ""  # drop reference ASAP; never stored/logged

            client = OIDCClient(session)
            tokens = await self._exchange_code(client, code)
            return await self._validate_tokens(client, tokens, session)

    async def _exchange_and_validate(self, callback_input: str) -> dict[str, Any]:
        """Parse callback, exchange code, confirm API access via profile."""
        if self._code_verifier is None:
            self._begin_oidc()
        code = parse_callback(callback_input, self._state)
        session = async_get_clientsession(self.hass)
        client = OIDCClient(session)
        tokens = await self._exchange_code(client, code)
        return await self._validate_tokens(client, tokens, session)

    async def _exchange_code(self, client: OIDCClient, code: str) -> Any:
        """Exchange an authorization code, mapping errors to flow errors."""
        try:
            return await client.exchange_code(code, self._code_verifier or "")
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

    async def _validate_tokens(
        self, client: OIDCClient, tokens: Any, session: Any
    ) -> dict[str, Any]:
        """Confirm the token works against the device API; learn identity."""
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
        """Reauth: same method choice as initial setup."""
        return self.async_show_menu(
            step_id="reauth_confirm",
            menu_options=["credentials", "callback"],
        )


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


class LoginFlowFailed(HomeAssistantError):
    """Form login hit an unexpected page; use paste-callback fallback."""
