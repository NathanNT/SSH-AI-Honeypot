"""Approximate location of an address, from a local database file only.

No address is ever sent to a third party. Without HONEY_GEOIP_DB (an .mmdb file such as
DB-IP Lite or GeoLite2 City), sessions simply have no position on the map.
"""

from __future__ import annotations


class GeoLookup:
    def __init__(self, path: str = ""):
        self.reader = None
        if path:
            import maxminddb

            self.reader = maxminddb.open_database(path)

    def find(self, ip: str) -> dict:
        if self.reader is None:
            return {}
        try:
            row = self.reader.get(ip)
        except ValueError:
            return {}
        if not isinstance(row, dict):
            return {}
        place = row.get("location") or {}
        return {
            "country": (row.get("country") or {}).get("iso_code"),
            "city": ((row.get("city") or {}).get("names") or {}).get("en"),
            "lat": place.get("latitude"),
            "lon": place.get("longitude"),
        }
