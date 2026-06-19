"""
External threat intelligence feed management.
Fetches and caches no-auth public feeds.
Supports user-defined feeds with optional auth headers.
"""

import ipaddress
import requests
import time
import threading
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

FEED_CACHE_TTL = 3600  # 1 hour


@dataclass
class FeedConfig:
    name: str
    url: str
    feed_type: str          # "plain_ip", "cidr", "mixed"
    category: str           # e.g. "Botnet C2", "Scanner", "Malware"
    enabled: bool = True
    auth_headers: dict = field(default_factory=dict)
    comment_char: str = "#"
    description: str = ""


# --- Built-in no-auth feeds ---
DEFAULT_FEEDS = [
    FeedConfig(
        name="Feodo Tracker (Botnet C2)",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        feed_type="plain_ip",
        category="Botnet C2",
        description="Abuse.ch — active botnet C2 IPs (Emotet, TrickBot, QakBot etc.)",
    ),
    FeedConfig(
        name="Feodo Tracker (Recommended Blocks)",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        feed_type="plain_ip",
        category="Botnet C2",
        description="Abuse.ch — recommended block list including aggressive C2s",
    ),
    FeedConfig(
        name="Spamhaus DROP",
        url="https://www.spamhaus.org/drop/drop.txt",
        feed_type="cidr",
        category="Hijacked/Malicious Netblock",
        description="Spamhaus — Don't Route Or Peer: hijacked netblocks",
    ),
    FeedConfig(
        name="Spamhaus EDROP",
        url="https://www.spamhaus.org/drop/edrop.txt",
        feed_type="cidr",
        category="Hijacked/Malicious Netblock",
        description="Spamhaus — Extended DROP: delegated netblocks controlled by criminals",
    ),
    FeedConfig(
        name="CINS Army",
        url="https://cinsscore.com/list/ci-badguys.txt",
        feed_type="plain_ip",
        category="Known Bad Actor",
        description="Sentinel IPS — active scanners and attack sources",
    ),
    FeedConfig(
        name="Emerging Threats Compromised IPs",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        feed_type="plain_ip",
        category="Compromised Host",
        description="Emerging Threats — known compromised hosts",
    ),
    FeedConfig(
        name="Abuse.ch URLhaus IPs",
        url="https://urlhaus.abuse.ch/downloads/text/",
        feed_type="plain_ip",
        category="Malware Distribution",
        description="Abuse.ch URLhaus — IPs hosting malware payloads",
        comment_char="#",
    ),
]


class FeedCache:
    """Thread-safe cache for fetched feed data."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cache: dict[str, dict] = {}  # feed_name -> {networks, fetched_at}

    def get(self, feed_name: str) -> Optional[list]:
        with self._lock:
            entry = self._cache.get(feed_name)
            if entry and (time.time() - entry["fetched_at"]) < FEED_CACHE_TTL:
                return entry["networks"]
        return None

    def set(self, feed_name: str, networks: list):
        with self._lock:
            self._cache[feed_name] = {
                "networks": networks,
                "fetched_at": time.time(),
            }

    def invalidate(self, feed_name: str):
        with self._lock:
            self._cache.pop(feed_name, None)

    def age_minutes(self, feed_name: str) -> Optional[float]:
        with self._lock:
            entry = self._cache.get(feed_name)
            if entry:
                return (time.time() - entry["fetched_at"]) / 60
        return None


_cache = FeedCache()


def fetch_feed(feed: FeedConfig) -> tuple[list, str]:
    """
    Fetch a feed and return (list_of_ip_network_objects, status_message).
    Uses cache if available and fresh.
    """
    cached = _cache.get(feed.name)
    if cached is not None:
        age = _cache.age_minutes(feed.name)
        return cached, f"cached ({age:.0f}m ago)"

    try:
        headers = {"User-Agent": "ThreatIntelTool/1.0"}
        headers.update(feed.auth_headers)
        resp = requests.get(feed.url, headers=headers, timeout=15)
        resp.raise_for_status()
    except requests.exceptions.RequestException as e:
        logger.warning(f"Feed fetch failed [{feed.name}]: {e}")
        return [], f"fetch error: {e}"

    networks = []
    for line in resp.text.splitlines():
        line = line.strip()
        if not line or line.startswith(feed.comment_char):
            continue
        # Strip inline comments
        line = line.split(feed.comment_char)[0].strip()
        if not line:
            continue
        # Some feeds include ; separated fields
        line = line.split(";")[0].strip()
        # Parse as network or host
        try:
            net = ipaddress.ip_network(line, strict=False)
            networks.append(net)
        except ValueError:
            # Try extracting just an IP if there's trailing data
            parts = line.split()
            if parts:
                try:
                    net = ipaddress.ip_network(parts[0], strict=False)
                    networks.append(net)
                except ValueError:
                    continue

    _cache.set(feed.name, networks)
    return networks, f"fetched ({len(networks)} entries)"


def check_ip_against_feed(ip_str: str, feed: FeedConfig) -> tuple[bool, str]:
    """
    Returns (hit, status_msg).
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "invalid IP"

    networks, status = fetch_feed(feed)
    for net in networks:
        if ip in net:
            return True, status
    return False, status


def check_ip_all_feeds(
    ip_str: str, feeds: list[FeedConfig]
) -> dict[str, dict]:
    """
    Check one IP against all enabled feeds.
    Returns dict: feed_name -> {hit: bool, category: str, status: str}
    """
    results = {}
    for feed in feeds:
        if not feed.enabled:
            continue
        hit, status = check_ip_against_feed(ip_str, feed)
        results[feed.name] = {
            "hit": hit,
            "category": feed.category if hit else None,
            "status": status,
            "description": feed.description,
        }
    return results


def get_feed_cache_status(feeds: list[FeedConfig]) -> dict[str, Optional[float]]:
    """Return cache age in minutes for each feed, None if not cached."""
    return {f.name: _cache.age_minutes(f.name) for f in feeds}


def invalidate_all_caches(feeds: list[FeedConfig]):
    for f in feeds:
        _cache.invalidate(f.name)
