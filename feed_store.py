"""
Persistent feed configuration storage.
Built-in feeds are defined in code; custom feeds are saved to feeds.json.
Auth header VALUES are never stored on disk — only the .env key name.
The app resolves values from the environment at runtime.
"""

import json
import os
from copy import deepcopy
from dataclasses import asdict
from dotenv import load_dotenv

load_dotenv(
    dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    override=True,
)

FEEDS_JSON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "feeds_custom.json")


def _resolve_auth(auth_env_var: str) -> dict:
    """
    Given an env var name like 'FEED_AUTH_ABUSEIPDB', return
    {'Authorization': 'Bearer <value>'} or similar based on convention.
    Returns empty dict if var is not set.
    The env var value should be the full header value, e.g. 'Bearer abc123'.
    The env var name encodes the header name as:
        FEED_AUTH_<FEEDNAME>_HEADER=<header-name>   (optional, defaults to Authorization)
        FEED_AUTH_<FEEDNAME>=<header-value>
    """
    if not auth_env_var:
        return {}
    value = os.environ.get(auth_env_var, "")
    if not value:
        return {}
    # Look for optional header name override e.g. FEED_AUTH_ABUSEIPDB_HEADER=Key
    header_name_var = auth_env_var + "_HEADER"
    header_name = os.environ.get(header_name_var, "Authorization")
    return {header_name: value}


# ── Feed data structure ───────────────────────────────────────────────────────

class FeedRecord:
    """
    Serializable feed record. auth_env_var stores the .env key name only.
    auth_headers are resolved at runtime and never persisted.
    """
    def __init__(
        self,
        name: str,
        url: str,
        feed_type: str,
        category: str,
        description: str = "",
        enabled: bool = True,
        comment_char: str = "#",
        auth_env_var: str = "",      # e.g. "FEED_AUTH_ABUSEIPDB"
        builtin: bool = False,
    ):
        self.name        = name
        self.url         = url
        self.feed_type   = feed_type
        self.category    = category
        self.description = description
        self.enabled     = enabled
        self.comment_char = comment_char
        self.auth_env_var = auth_env_var
        self.builtin     = builtin

    def to_feed_config(self):
        """Convert to feeds.FeedConfig with resolved auth headers."""
        from feeds import FeedConfig
        return FeedConfig(
            name=self.name,
            url=self.url,
            feed_type=self.feed_type,
            category=self.category,
            description=self.description,
            enabled=self.enabled,
            comment_char=self.comment_char,
            auth_headers=_resolve_auth(self.auth_env_var),
        )

    def to_dict(self) -> dict:
        return {
            "name":         self.name,
            "url":          self.url,
            "feed_type":    self.feed_type,
            "category":     self.category,
            "description":  self.description,
            "enabled":      self.enabled,
            "comment_char": self.comment_char,
            "auth_env_var": self.auth_env_var,
            "builtin":      self.builtin,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FeedRecord":
        return cls(**{k: v for k, v in d.items() if k in cls.__init__.__code__.co_varnames})


# ── Built-in feed definitions ─────────────────────────────────────────────────

BUILTIN_FEEDS: list[FeedRecord] = [
    FeedRecord(
        name="Feodo Tracker (Botnet C2)",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        feed_type="plain_ip", category="Botnet C2", builtin=True,
        description="Abuse.ch — active botnet C2 IPs (Emotet, TrickBot, QakBot etc.)",
    ),
    FeedRecord(
        name="Feodo Tracker (Recommended Blocks)",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        feed_type="plain_ip", category="Botnet C2", builtin=True,
        description="Abuse.ch — recommended block list including aggressive C2s",
    ),
    FeedRecord(
        name="Spamhaus DROP",
        url="https://www.spamhaus.org/drop/drop.txt",
        feed_type="cidr", category="Hijacked/Malicious Netblock", builtin=True,
        description="Spamhaus — Don't Route Or Peer: hijacked netblocks",
    ),
    FeedRecord(
        name="Spamhaus EDROP",
        url="https://www.spamhaus.org/drop/edrop.txt",
        feed_type="cidr", category="Hijacked/Malicious Netblock", builtin=True,
        description="Spamhaus — Extended DROP: delegated netblocks controlled by criminals",
    ),
    FeedRecord(
        name="CINS Army",
        url="https://cinsscore.com/list/ci-badguys.txt",
        feed_type="plain_ip", category="Known Bad Actor", builtin=True,
        description="Sentinel IPS — active scanners and attack sources",
    ),
    FeedRecord(
        name="Emerging Threats Compromised IPs",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        feed_type="plain_ip", category="Compromised Host", builtin=True,
        description="Emerging Threats — known compromised hosts",
    ),
    FeedRecord(
        name="Abuse.ch URLhaus IPs",
        url="https://urlhaus.abuse.ch/downloads/text/",
        feed_type="plain_ip", category="Malware Distribution", builtin=True,
        description="Abuse.ch URLhaus — IPs hosting malware payloads",
    ),
]

_BUILTIN_NAMES = {f.name for f in BUILTIN_FEEDS}


# ── Persistence ───────────────────────────────────────────────────────────────

def _load_json() -> dict:
    """Load feeds_custom.json. Returns empty structure if missing."""
    if not os.path.exists(FEEDS_JSON):
        return {"builtin_state": {}, "custom_feeds": []}
    try:
        with open(FEEDS_JSON) as f:
            return json.load(f)
    except Exception:
        return {"builtin_state": {}, "custom_feeds": []}


def _save_json(data: dict):
    with open(FEEDS_JSON, "w") as f:
        json.dump(data, f, indent=2)


def load_all_feeds() -> list[FeedRecord]:
    """
    Return merged list: built-ins (with persisted enabled state) + custom feeds.
    """
    data = _load_json()
    builtin_state = data.get("builtin_state", {})
    custom_raw    = data.get("custom_feeds", [])

    feeds = []
    for bf in BUILTIN_FEEDS:
        rec = deepcopy(bf)
        if rec.name in builtin_state:
            rec.enabled = builtin_state[rec.name].get("enabled", rec.enabled)
        feeds.append(rec)

    for d in custom_raw:
        try:
            feeds.append(FeedRecord.from_dict(d))
        except Exception:
            pass

    return feeds


def save_all_feeds(feeds: list[FeedRecord]):
    """Persist enabled state for built-ins and full records for custom feeds."""
    builtin_state = {}
    custom_feeds  = []

    for f in feeds:
        if f.builtin:
            builtin_state[f.name] = {"enabled": f.enabled}
        else:
            custom_feeds.append(f.to_dict())

    _save_json({"builtin_state": builtin_state, "custom_feeds": custom_feeds})


def add_custom_feed(feeds: list[FeedRecord], record: FeedRecord) -> list[FeedRecord]:
    feeds.append(record)
    save_all_feeds(feeds)
    return feeds


def update_feed(feeds: list[FeedRecord], name: str, **kwargs) -> list[FeedRecord]:
    """Update fields on a feed by name. Persists after update."""
    for f in feeds:
        if f.name == name:
            for k, v in kwargs.items():
                if hasattr(f, k):
                    setattr(f, k, v)
            break
    save_all_feeds(feeds)
    return feeds


def delete_custom_feed(feeds: list[FeedRecord], name: str) -> list[FeedRecord]:
    """Delete a custom feed. Built-ins cannot be deleted."""
    feeds = [f for f in feeds if not (f.name == name and not f.builtin)]
    save_all_feeds(feeds)
    return feeds


def toggle_feed(feeds: list[FeedRecord], name: str, enabled: bool) -> list[FeedRecord]:
    return update_feed(feeds, name, enabled=enabled)


def to_feed_configs(feeds: list[FeedRecord]):
    """Convert to FeedConfig objects for use with the feeds module."""
    return [f.to_feed_config() for f in feeds]
