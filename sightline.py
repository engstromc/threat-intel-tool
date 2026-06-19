"""
Sightline threat intel correlation.
Calls Sightline API directly — no proxy required.
Credentials passed via SightlineConfig (from .env or UI).
"""

import ipaddress
import logging
import os
import requests
import urllib3
from dataclasses import dataclass, field
from typing import Optional
from dotenv import load_dotenv

load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"), override=True)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)


@dataclass
class SightlineConfig:
    host: str
    api_token: str
    api_version: str = "v13"
    verify_ssl: bool = False

    def base_url(self) -> str:
        host = self.host.rstrip("/")
        if not host.startswith("http"):
            host = f"https://{host}"
        return f"{host}/api/sp/{self.api_version}"

    def headers(self) -> dict:
        return {
            "Accept": "application/json",
            "X-Arbux-APIToken": self.api_token,
        }

    def is_valid(self) -> bool:
        return bool(self.host and self.api_token)


def config_from_env() -> SightlineConfig:
    """Load config from environment / .env file."""
    return SightlineConfig(
        host=os.environ.get("SIGHTLINE_HOST", ""),
        api_token=os.environ.get("SIGHTLINE_API_KEY", ""),
        api_version=os.environ.get("SIGHTLINE_API_VERSION", "v13"),
        verify_ssl=os.environ.get("SIGHTLINE_VERIFY_SSL", "false").lower() == "true",
    )


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class SecurityMO:
    id: str
    name: str
    description: str
    atlas_feed_id: Optional[str]
    match_type: str
    source_tag: str = "security"       # tag that caused this MO to be loaded
    cidr_blocks: list = field(default_factory=list)
    filter_list_id: Optional[str] = None


@dataclass
class FilterList:
    id: str
    name: str
    atlas_feed_id: Optional[str]
    description: str = ""
    networks: list = field(default_factory=list)


# ── Network parsing ───────────────────────────────────────────────────────────

def _parse_networks(raw: str) -> list:
    networks = []
    for token in raw.replace(",", " ").split():
        try:
            networks.append(ipaddress.ip_network(token.strip(), strict=False))
        except ValueError:
            logger.debug(f"Could not parse network token: {token}")
    return networks


def _parse_entry_list(entries: list) -> list:
    networks = []
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            logger.debug(f"Could not parse filter list entry: {entry}")
    return networks


def _ip_in_networks(ip_str: str, networks: list) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in networks)


# ── Pagination ────────────────────────────────────────────────────────────────

PAGE_SIZE = 100

def _paginate_all(cfg: SightlineConfig, path: str, extra_params: dict = None) -> tuple[list, Optional[str]]:
    """
    Fetch all pages from a Sightline endpoint.
    Uses meta.pagination.totalPages as the primary stop signal.
    """
    url = f"{cfg.base_url()}/{path.lstrip('/')}"
    all_data = []
    page = 1

    while True:
        params = {"perPage": PAGE_SIZE, "page": page}
        if extra_params:
            params.update(extra_params)

        try:
            resp = requests.get(
                url, headers=cfg.headers(), params=params,
                verify=cfg.verify_ssl, timeout=30,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.HTTPError as e:
            detail = f"{e} — {resp.text[:300]}"
            logger.error(f"HTTP error: {detail}")
            return all_data, detail
        except Exception as e:
            logger.error(f"Request error: {e}")
            return all_data, str(e)

        items = data.get("data", [])
        all_data.extend(items)

        pagination = data.get("meta", {}).get("pagination", {})
        total_pages = pagination.get("totalPages")
        total_count = pagination.get("totalCount")

        logger.info(f"page={page}/{total_pages} got={len(items)} total={len(all_data)}/{total_count}")

        if not items:
            break
        if total_pages is not None and page >= int(total_pages):
            break
        if total_count is not None and len(all_data) >= int(total_count):
            break
        if len(items) < PAGE_SIZE:
            break

        page += 1

    return all_data, None


def _get_one(cfg: SightlineConfig, path: str) -> tuple[Optional[dict], Optional[str]]:
    """Fetch a single resource."""
    url = f"{cfg.base_url()}/{path.lstrip('/')}"
    try:
        resp = requests.get(url, headers=cfg.headers(), verify=cfg.verify_ssl, timeout=30)
        resp.raise_for_status()
        return resp.json(), None
    except requests.exceptions.HTTPError as e:
        return None, f"{e} — {resp.text[:300]}"
    except Exception as e:
        return None, str(e)


# ── Data loading ──────────────────────────────────────────────────────────────

def _items_to_mos(items: list, source_tag: str) -> list[SecurityMO]:
    """Parse a list of managed object API items into SecurityMO objects."""
    mos = []
    for item in items:
        attrs = item.get("attributes", {})
        match_type = attrs.get("match_type", "")
        mo = SecurityMO(
            id=item.get("id", ""),
            name=attrs.get("name", "Unknown"),
            description=attrs.get("description", ""),
            atlas_feed_id=attrs.get("atlas_feed_id"),
            match_type=match_type,
            source_tag=source_tag,
        )
        if match_type == "cidr_blocks":
            mo.cidr_blocks = _parse_networks(attrs.get("match", ""))
        else:
            rels = item.get("relationships", {})
            fl_rel = rels.get("filter_list") or rels.get("tms_filter_list")
            if fl_rel:
                mo.filter_list_id = str(fl_rel.get("data", {}).get("id", "")) or None
            if not mo.filter_list_id:
                mo.filter_list_id = attrs.get("filter_list_id") or attrs.get("filter_list_gid")
        mos.append(mo)
    return mos


def load_security_mos(cfg: SightlineConfig) -> tuple[list[SecurityMO], str]:
    """
    Fetch MOs tagged 'security' and MOs tagged 'Known DDoS Sources for Host Detection',
    deduplicate by ID, and return the combined list.
    """
    tags = [
        ("security",           "Security"),
        ("Known DDoS Sources for Host Detection", "Known DDoS Sources"),
    ]

    seen_ids: set[str] = set()
    all_mos: list[SecurityMO] = []
    errors: list[str] = []

    for tag_value, tag_label in tags:
        items, err = _paginate_all(
            cfg, "managed_objects/",
            {"filter[]": f"attributes/tags.eq.{tag_value}"}
        )
        if err and not items:
            errors.append(f"{tag_label}: {err}")
            continue
        for mo in _items_to_mos(items, tag_value):
            if mo.id not in seen_ids:
                seen_ids.add(mo.id)
                all_mos.append(mo)

    status = f"Loaded {len(all_mos)} MOs (security + known DDoS sources)"
    if errors:
        status += " — errors: " + "; ".join(errors)
    return all_mos, status


def load_filter_lists(cfg: SightlineConfig, resolve_entries: bool = True) -> tuple[list[FilterList], str]:
    items, err = _paginate_all(cfg, "tms_filter_lists/")
    if err and not items:
        return [], f"Error fetching filter lists: {err}"

    filter_lists = []
    for item in items:
        attrs = item.get("attributes", {})
        fl = FilterList(
            id=str(item.get("id", "")),
            name=attrs.get("name", "Unknown"),
            atlas_feed_id=attrs.get("atlas_feed_id"),
            description=attrs.get("description", ""),
        )
        if resolve_entries and fl.id:
            entries, entry_err = load_filter_list_entries(cfg, fl.id)
            if entry_err:
                logger.warning(f"Could not load entries for filter list {fl.id}: {entry_err}")
            else:
                fl.networks = _parse_entry_list(entries)
        filter_lists.append(fl)

    return filter_lists, f"Loaded {len(filter_lists)} filter lists"


def load_filter_list_entries(cfg: SightlineConfig, fl_id: str) -> tuple[list, Optional[str]]:
    data, err = _get_one(cfg, f"tms_filter_lists/{fl_id}/entries")
    if err:
        return [], err
    entries = data.get("data", {}).get("attributes", {}).get("entries", [])
    return entries, None


def resolve_mo_filter_lists(mos: list[SecurityMO], filter_lists: list[FilterList]) -> list[SecurityMO]:
    fl_map = {fl.id: fl for fl in filter_lists}
    for mo in mos:
        if mo.match_type != "cidr_blocks" and mo.filter_list_id:
            fl = fl_map.get(str(mo.filter_list_id))
            if fl:
                mo.cidr_blocks = fl.networks
    return mos


# ── Correlation ───────────────────────────────────────────────────────────────

def correlate_ip_with_mos(ip_str: str, mos: list[SecurityMO]) -> list[dict]:
    hits = []
    for mo in mos:
        if _ip_in_networks(ip_str, mo.cidr_blocks):
            hits.append({
                "mo_id": mo.id,
                "name": mo.name,
                "description": mo.description,
                "atlas_feed_id": mo.atlas_feed_id,
                "match_type": mo.match_type,
                "filter_list_id": mo.filter_list_id,
                "source_tag": mo.source_tag,
            })
    return hits


def correlate_ip_with_filter_lists(ip_str: str, filter_lists: list[FilterList]) -> list[dict]:
    hits = []
    for fl in filter_lists:
        if not fl.networks:
            continue
        if _ip_in_networks(ip_str, fl.networks):
            hits.append({
                "fl_id": fl.id,
                "name": fl.name,
                "atlas_feed_id": fl.atlas_feed_id,
                "description": fl.description,
            })
    return hits


def fetch_alert_source_ips(cfg: SightlineConfig, alert_id: str) -> tuple[list[str], str]:
    data, err = _get_one(cfg, f"alerts/{alert_id}/source_ip_addresses")
    if err:
        return [], f"Error fetching alert {alert_id}: {err}"

    ips = []
    raw_data = data.get("data", {})

    if isinstance(raw_data, dict):
        attrs = raw_data.get("attributes", {})
        for key in ("source_ips", "addresses", "ip_addresses", "source_ip_addresses", "entries"):
            val = attrs.get(key)
            if isinstance(val, list) and val:
                ips.extend([str(v) for v in val])
                break
        if not ips:
            ip = attrs.get("address") or attrs.get("ip") or attrs.get("ip_address")
            if ip:
                ips.append(str(ip))
    elif isinstance(raw_data, list):
        for item in raw_data:
            attrs = item.get("attributes", {})
            ip = attrs.get("address") or attrs.get("ip") or attrs.get("ip_address")
            if ip:
                ips.append(str(ip))

    return ips, f"Found {len(ips)} source IPs for alert {alert_id}"
