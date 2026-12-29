"""The HBX Controls integration (OIDC fork of sslivins/hass_hbxcontrols)."""
from __future__ import annotations

import logging
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import DOMAIN
from .coordinator import HBXControlsDataUpdateCoordinator

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.CLIMATE,
    Platform.NUMBER,
    Platform.SWITCH,
    Platform.SELECT,
    Platform.WATER_HEATER,
    Platform.WEATHER,
]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up HBX Controls from a config entry."""
    coordinator = HBXControlsDataUpdateCoordinator(hass, entry)
    
    await coordinator.async_config_entry_first_refresh()
    
    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN][entry.entry_id] = coordinator
    
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Reload when options (scan interval) change. Note: refresh-token
    # rotation also updates entry.data via async_update_entry, which fires
    # this listener; async_reload_entry is only invoked for options
    # changes because HA passes the entry and we compare options below.
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    if unload_ok := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        coordinator = hass.data[DOMAIN].pop(entry.entry_id)
        await coordinator.async_shutdown()
    
    return unload_ok


async def async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload config entry."""
    await async_unload_entry(hass, entry)
    await async_setup_entry(hass, entry)


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload only when options changed, not on refresh-token rotation."""
    coordinator = hass.data.get(DOMAIN, {}).get(entry.entry_id)
    if coordinator is None:
        return
    from .const import CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL

    desired = entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
    if desired != coordinator._scan_interval:
        await hass.config_entries.async_reload(entry.entry_id)


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Migrate v1 (username/password) entries to v2 (OIDC refresh token).

    Old credentials are dropped; the entry will fail its first refresh
    with ConfigEntryAuthFailed and HA will prompt reauth, which runs the
    OIDC paste-callback flow and stores a refresh token.
    """
    if entry.version == 1:
        data = {k: v for k, v in entry.data.items()
                if k not in ("username", "password")}
        hass.config_entries.async_update_entry(entry, data=data, version=2)
        _LOGGER.info("Migrated HBX Controls entry to OIDC (v2); reauth required")
    return True
