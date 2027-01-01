import ipaddress
import time
from functools import lru_cache

import requests


PROVIDER = "ipwho.is"
PROVIDER_DOCS = "https://ipwhois.io/docs"
REQUEST_TIMEOUT_SECONDS = 8
CACHE_TTL_SECONDS = 24 * 60 * 60

_geolocation_cache = {}


def classify_ip(address):
    if not address:
        return {"eligible": False, "reason": "missing"}

    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return {"eligible": False, "reason": "invalid"}

    if parsed.is_multicast:
        return {"eligible": False, "reason": "multicast"}
    if parsed.is_loopback:
        return {"eligible": False, "reason": "loopback"}
    if parsed.is_link_local:
        return {"eligible": False, "reason": "link-local"}
    if parsed.is_private:
        return {"eligible": False, "reason": "private-or-reserved"}
    if parsed.is_reserved:
        return {"eligible": False, "reason": "reserved"}
    if parsed.is_unspecified:
        return {"eligible": False, "reason": "unspecified"}
    if not parsed.is_global:
        return {"eligible": False, "reason": "non-global"}

    return {"eligible": True, "reason": None}


def geolocate_ip(address):
    classification = classify_ip(address)
    if not classification["eligible"]:
        return {
            "ip": str(address),
            "eligible": False,
            "reason": classification["reason"],
            "status": "excluded",
            "latitude": None,
            "longitude": None,
        }

    key = str(address)
    cached = _geolocation_cache.get(key)
    if cached and time.time() - cached["cached_at"] < CACHE_TTL_SECONDS:
        return cached["value"]

    try:
        response = requests.get(
            f"https://{PROVIDER}/{key}",
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={"User-Agent": "CyberShield-SOC/1.0"},
        )
        response.raise_for_status()
        data = response.json()

        if not data.get("success"):
            value = {
                "ip": key,
                "eligible": True,
                "reason": None,
                "status": "unknown",
                "latitude": None,
                "longitude": None,
                "provider_error": data.get("message"),
            }
        else:
            latitude = data.get("latitude")
            longitude = data.get("longitude")
            if latitude is None or longitude is None:
                value = {
                    "ip": key,
                    "eligible": True,
                    "reason": None,
                    "status": "unknown",
                    "latitude": None,
                    "longitude": None,
                }
            else:
                value = {
                    "ip": key,
                    "eligible": True,
                    "reason": None,
                    "status": "geolocated",
                    "latitude": float(latitude),
                    "longitude": float(longitude),
                    "city": data.get("city"),
                    "region": data.get("region"),
                    "country": data.get("country"),
                    "country_code": data.get("country_code"),
                    "asn": data.get("connection", {}).get("asn") if isinstance(data.get("connection"), dict) else None,
                    "isp": data.get("connection", {}).get("isp") if isinstance(data.get("connection"), dict) else None,
                    "accuracy_type": "IP registration/network-estimated location",
                    "provider": PROVIDER,
                }
    except requests.RequestException as exc:
        value = {
            "ip": key,
            "eligible": True,
            "reason": None,
            "status": "unavailable",
            "latitude": None,
            "longitude": None,
            "provider_error": str(exc),
        }

    _geolocation_cache[key] = {"cached_at": time.time(), "value": value}
    return value


def geolocation_cache_size():
    return len(_geolocation_cache)


def clear_geolocation_cache():
    _geolocation_cache.clear()
