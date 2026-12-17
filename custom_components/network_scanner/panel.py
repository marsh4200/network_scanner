"""The Network Scanner page in the Home Assistant sidebar, and its data."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import voluptuous as vol

from homeassistant.components import panel_custom, websocket_api
from homeassistant.components.http import StaticPathConfig
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store

from .const import DOMAIN, UNKNOWN_DEVICE, UNKNOWN_VENDOR
from .identify import identify
from .naming import async_name_device
from .scanner import normalize_mac, validate_device_name

_URL = f"/{DOMAIN}_files"
_DATA = f"{DOMAIN}_panel"


def _loaded(hass: HomeAssistant) -> list[Any]:
    return hass.config_entries.async_loaded_entries(DOMAIN)


async def async_setup_panel(hass: HomeAssistant) -> None:
    """Add the sidebar page and the commands it uses."""
    store: Store[dict[str, Any]] = Store(hass, 1, f"{DOMAIN}.identities")
    hass.data[_DATA] = {
        "store": store,
        "found": await store.async_load() or {},
        "lock": asyncio.Lock(),
    }
    for command in (ws_devices, ws_scan, ws_name):
        websocket_api.async_register_command(hass, command)

    script = Path(__file__).parent / "frontend" / "panel.js"
    await hass.http.async_register_static_paths(
        [StaticPathConfig(f"{_URL}/panel.js", str(script), False)]
    )
    await panel_custom.async_register_panel(
        hass,
        frontend_url_path="network-scanner",
        webcomponent_name="network-scanner-panel",
        module_url=f"{_URL}/panel.js?v={int(script.stat().st_mtime)}",
        sidebar_title="Network Scanner",
        sidebar_icon="mdi:lan",
        require_admin=True,
    )


@callback
def _snapshot(hass: HomeAssistant) -> dict[str, Any]:
    """Return every device from every configured range, ready to show."""
    found = hass.data[_DATA]["found"]
    devices: dict[str, dict[str, Any]] = {}
    last_scan = None
    failed = False
    for entry in _loaded(hass):
        coordinator = entry.runtime_data
        failed = failed or not coordinator.last_update_success
        if (data := coordinator.data) is None:
            continue
        last_scan = max(filter(None, (last_scan, data.finished.isoformat())))
        for device in [*data.devices, *data.inactive]:
            mac = device["mac"]
            if mac in devices and device["status"] != "active":
                continue
            extra = found.get(mac, {})
            known = device["name"] not in (UNKNOWN_DEVICE, "")
            vendor = device["vendor"] if device["vendor"] != UNKNOWN_VENDOR else ""
            devices[mac] = {
                "mac": mac,
                "ip": device["ip"],
                "name": (device["name"] if known else "")
                or device.get("ha_name")
                or extra.get("name")
                or device["hostname"],
                "type": (device["type"] if device["type"] != UNKNOWN_DEVICE else "")
                or device.get("kind")
                or extra.get("type", ""),
                "maker": device.get("manufacturer") or vendor,
                "model": device.get("model") or extra.get("model", ""),
                "services": extra.get("services", []),
                "web": extra.get("web", ""),
                "online": device["status"] == "active",
                "saved": mac in coordinator.known_devices,
                "first_seen": device.get("first_seen"),
                "last_seen": device["last_seen"],
                "entry_id": entry.entry_id,
            }
    return {
        "configured": bool(_loaded(hass)),
        "failed": failed,
        "last_scan": last_scan,
        "devices": list(devices.values()),
    }


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/devices"})
@callback
def ws_devices(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]
) -> None:
    """Return the devices from the latest scan."""
    connection.send_result(msg["id"], _snapshot(hass))


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/scan"})
@websocket_api.async_response
async def ws_scan(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]
) -> None:
    """Scan now, then work out names and types."""
    data = hass.data[_DATA]
    async with data["lock"]:
        coordinators = [entry.runtime_data for entry in _loaded(hass)]
        await asyncio.gather(*(c.async_refresh() for c in coordinators))
        hosts = {
            device["mac"]: device
            for c in coordinators
            if c.last_update_success
            for device in c.scanned
        }
        request = [
            {
                "ip": device["ip"],
                "vendor": device["vendor"] if device["vendor"] != UNKNOWN_VENDOR else "",
                "hostname": device["hostname"],
            }
            for device in hosts.values()
        ]
        results = await hass.async_add_executor_job(identify, request)
        for mac, device in hosts.items():
            new = results.get(device["ip"], {})
            old = data["found"].get(mac, {})
            # a sleeping device may not answer this time: keep what it said before
            data["found"][mac] = {
                key: value or old.get(key, value) for key, value in new.items()
            }
        await data["store"].async_save(data["found"])
    connection.send_result(msg["id"], _snapshot(hass))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/name",
        vol.Required("entry_id"): str,
        vol.Required("mac"): str,
        vol.Required("name"): str,
    }
)
@websocket_api.async_response
async def ws_name(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]
) -> None:
    """Save a device name to Known devices."""
    mac = normalize_mac(msg["mac"])
    name = validate_device_name(msg["name"])
    entry = next((e for e in _loaded(hass) if e.entry_id == msg["entry_id"]), None)
    if mac is None or name is None or entry is None:
        connection.send_error(msg["id"], "invalid_name", "That name can't be saved")
        return
    await async_name_device(hass, entry, mac, name)
    connection.send_result(msg["id"], _snapshot(hass))
