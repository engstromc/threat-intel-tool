"""
Sightline Threat Intel Enrichment Tool
Correlates alert source IPs against Sightline Security MOs,
Filter Lists, and external open-source threat intel feeds.
"""

import streamlit as st
import pandas as pd
import time
from datetime import datetime, timedelta
import threading
from copy import deepcopy
from dataclasses import asdict

import sightline as sl
import feeds as fi
import feed_store as fs

# ── Page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Threat Intel Enrichment",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
    --bg-primary:    #0B1120;
    --bg-panel:      #1A2540;
    --bg-panel-alt:  #141E35;
    --bg-input:      #0F1A30;
    --accent-cyan:   #00D4FF;
    --accent-cyan-d: #0099BB;
    --red:           #FF4D6D;
    --amber:         #FFB347;
    --green:         #4ADE80;
    --purple:        #A78BFA;
    --text-primary:  #E8EDF5;
    --text-muted:    #8892A4;
    --text-dim:      #4A5568;
    --border:        #243050;
}

html, body, [data-testid="stAppViewContainer"] {
    background-color: var(--bg-primary) !important;
    font-family: 'Inter', sans-serif;
    color: var(--text-primary);
}

[data-testid="stSidebar"] {
    background-color: var(--bg-panel-alt) !important;
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] * {
    color: var(--text-primary) !important;
}

h1, h2, h3 { font-family: 'Inter', sans-serif; font-weight: 600; }

/* Header bar */
.ti-header {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 20px 0 8px 0;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
}
.ti-header-icon {
    font-size: 32px;
    line-height: 1;
}
.ti-header-title {
    font-size: 22px;
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: -0.3px;
}
.ti-header-sub {
    font-size: 12px;
    color: var(--text-muted);
    font-family: 'JetBrains Mono', monospace;
    margin-top: 2px;
}

/* Stat chips */
.stat-row {
    display: flex;
    gap: 12px;
    margin-bottom: 20px;
    flex-wrap: wrap;
}
.stat-chip {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 18px;
    min-width: 110px;
}
.stat-chip .val {
    font-size: 24px;
    font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
}
.stat-chip .lbl {
    font-size: 11px;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    margin-top: 2px;
}
.val-red    { color: var(--red); }
.val-amber  { color: var(--amber); }
.val-green  { color: var(--green); }
.val-cyan   { color: var(--accent-cyan); }
.val-plain  { color: var(--text-primary); }

/* Source matrix table */
.matrix-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    font-family: 'Inter', sans-serif;
}
.matrix-table th {
    background: var(--bg-panel-alt);
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
}
.matrix-table td {
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
}
.matrix-table tr:hover td { background: var(--bg-panel-alt); }

.ip-cell {
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    color: var(--text-primary);
    font-weight: 500;
}

/* Threat source cells */
.src-cell { text-align: center; }
.dot-hit-high {
    display: inline-block;
    width: 28px; height: 28px;
    border-radius: 6px;
    background: var(--red);
    line-height: 28px;
    text-align: center;
    font-size: 14px;
    box-shadow: 0 0 8px rgba(255,77,109,0.5);
}
.dot-hit-med {
    display: inline-block;
    width: 28px; height: 28px;
    border-radius: 6px;
    background: var(--amber);
    line-height: 28px;
    text-align: center;
    font-size: 14px;
    box-shadow: 0 0 6px rgba(255,179,71,0.4);
}
.dot-miss {
    display: inline-block;
    width: 28px; height: 28px;
    border-radius: 6px;
    background: var(--bg-input);
    border: 1px solid var(--border);
    line-height: 28px;
    text-align: center;
    font-size: 12px;
    color: var(--text-dim);
}

/* Score badge */
.score-badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 600;
    font-family: 'JetBrains Mono', monospace;
}
.score-critical { background: rgba(255,77,109,0.2);  color: var(--red);    border: 1px solid var(--red); }
.score-high     { background: rgba(255,179,71,0.2);  color: var(--amber);  border: 1px solid var(--amber); }
.score-low      { background: rgba(74,222,128,0.15); color: var(--green);  border: 1px solid var(--green); }
.score-clean    { background: rgba(72,85,104,0.3);   color: var(--text-muted); border: 1px solid var(--border); }

/* Detail panel */
.detail-panel {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 20px;
    margin: 8px 0;
}
.detail-panel h4 {
    color: var(--accent-cyan);
    font-size: 13px;
    font-weight: 600;
    margin: 0 0 10px 0;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}
.hit-item {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 8px 0;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
}
.hit-item:last-child { border-bottom: none; }
.hit-icon { font-size: 16px; flex-shrink: 0; margin-top: 1px; }
.hit-name { font-weight: 500; color: var(--text-primary); }
.hit-desc { color: var(--text-muted); font-size: 12px; margin-top: 2px; }
.hit-feed { font-family: 'JetBrains Mono', monospace; font-size: 11px;
            color: var(--accent-cyan); background: rgba(0,212,255,0.08);
            padding: 1px 6px; border-radius: 4px; display: inline-block; margin-top: 3px; }

/* Input area */
.stTextInput input {
    background: var(--bg-input) !important;
    border: 1px solid var(--border) !important;
    color: var(--text-primary) !important;
    border-radius: 8px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 14px !important;
}
.stTextInput input:focus {
    border-color: var(--accent-cyan) !important;
    box-shadow: 0 0 0 2px rgba(0,212,255,0.15) !important;
}

.stButton > button {
    background: var(--accent-cyan) !important;
    color: #000 !important;
    border: none !important;
    font-weight: 600 !important;
    border-radius: 8px !important;
    padding: 8px 24px !important;
    font-family: 'Inter', sans-serif !important;
}
.stButton > button:hover {
    background: var(--accent-cyan-d) !important;
}

.stSelectbox select, .stMultiSelect div {
    background: var(--bg-input) !important;
    color: var(--text-primary) !important;
    border-color: var(--border) !important;
}

.section-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.8px;
    color: var(--text-muted);
    margin-bottom: 8px;
}
.divider {
    border: none;
    border-top: 1px solid var(--border);
    margin: 20px 0;
}
.feed-status-ok   { color: var(--green);  font-size: 11px; }
.feed-status-err  { color: var(--red);    font-size: 11px; }
.feed-status-aged { color: var(--amber);  font-size: 11px; }

/* Stat chip filter buttons use Streamlit native buttons below each chip */
</style>
""", unsafe_allow_html=True)


# ── Session state init ────────────────────────────────────────────────────────
if "feed_records" not in st.session_state:
    st.session_state.feed_records = fs.load_all_feeds()
if "mos" not in st.session_state:
    st.session_state.mos = []
if "filter_lists" not in st.session_state:
    st.session_state.filter_lists = []
if "intel_loaded" not in st.session_state:
    st.session_state.intel_loaded = False
if "results" not in st.session_state:
    st.session_state.results = None
if "last_alert_id" not in st.session_state:
    st.session_state.last_alert_id = ""
if "active_filter" not in st.session_state:
    st.session_state.active_filter = "All IPs"
if "intel_loaded_at" not in st.session_state:
    st.session_state.intel_loaded_at = None   # datetime of last Sightline load
# Load credentials from .env as defaults
if "sl_config" not in st.session_state:
    _env_cfg = sl.config_from_env()
    st.session_state.sl_host    = _env_cfg.host
    st.session_state.sl_token   = _env_cfg.api_token
    st.session_state.sl_version = _env_cfg.api_version
    st.session_state.sl_verify  = _env_cfg.verify_ssl


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### 🛡 Threat Intel Tool")
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # Sightline credentials
    st.markdown('<div class="section-label">Sightline Connection</div>', unsafe_allow_html=True)
    with st.expander("⚙️ Connection Settings", expanded=not st.session_state.intel_loaded):
        st.session_state.sl_host = st.text_input(
            "Host", value=st.session_state.sl_host,
            placeholder="https://your-sightline-host",
        )
        st.session_state.sl_token = st.text_input(
            "API Token", value=st.session_state.sl_token,
            type="password", placeholder="API token",
        )
        st.session_state.sl_version = st.selectbox(
            "API Version",
            options=["v13", "v12", "v11", ""],
            index=["v13", "v12", "v11", ""].index(st.session_state.sl_version)
                   if st.session_state.sl_version in ["v13", "v12", "v11", ""] else 0,
            format_func=lambda v: v if v else "No version prefix",
        )
        st.session_state.sl_verify = st.checkbox("Verify SSL", value=st.session_state.sl_verify)

    def get_sl_config():
        return sl.SightlineConfig(
            host=st.session_state.sl_host,
            api_token=st.session_state.sl_token,
            api_version=st.session_state.sl_version,
            verify_ssl=st.session_state.sl_verify,
        )

    st.markdown('<div class="section-label">Sightline Intel</div>', unsafe_allow_html=True)
    if st.button("Load / Refresh Sightline Data", width='stretch'):
        cfg = get_sl_config()
        if not cfg.is_valid():
            st.error("Enter a host and API token first.")
        else:
            with st.spinner("Loading Security MOs and filter lists..."):
                mos, mo_msg = sl.load_security_mos(cfg)
                fls, fl_msg = sl.load_filter_lists(cfg, resolve_entries=True)
                mos = sl.resolve_mo_filter_lists(mos, fls)
                st.session_state.mos = mos
                st.session_state.filter_lists = fls
                st.session_state.intel_loaded = True
            # Auto-prefetch all enabled external feeds
            enabled_feeds = [c for c in fs.to_feed_configs(st.session_state.feed_records) if c.enabled]
            if enabled_feeds:
                prog = st.progress(0, text="Prefetching external feeds...")
                for idx, feed in enumerate(enabled_feeds):
                    fi.fetch_feed(feed)
                    prog.progress((idx + 1) / len(enabled_feeds), text=f"Fetching: {feed.name}")
                prog.empty()
            st.success(f"{mo_msg} · {fl_msg} · {len(enabled_feeds)} feeds prefetched")

    if st.session_state.intel_loaded:
        mo_count = len(st.session_state.mos)
        fl_count  = len(st.session_state.filter_lists)

        # Age display and staleness warning
        loaded_at = st.session_state.intel_loaded_at
        if loaded_at:
            age_mins = (datetime.now() - loaded_at).total_seconds() / 60
            age_str = (
                f"{int(age_mins)}m ago" if age_mins < 60
                else f"{age_mins/60:.1f}h ago"
            )
            if age_mins > 60:
                st.warning(
                    f"⚠️ Sightline data is {age_str} old. "
                    f"Filter lists and Security MOs may be stale — consider refreshing.",
                    icon=None,
                )
            elif age_mins > 30:
                st.caption(f"🕐 Last loaded {age_str} — approaching stale (>60m)")
            else:
                st.caption(f"✅ Last loaded {age_str}")

        st.caption(f"{mo_count} Security MOs | {fl_count} filter lists")
        with st.expander(f"📋 Security MOs ({mo_count})"):
            for mo in st.session_state.mos:
                feed_tag = f" `{mo.atlas_feed_id}`" if mo.atlas_feed_id else ""
                tag_label = " *(DDoS Sources)*" if mo.source_tag == "known_ddos_sources" else ""
                st.markdown(f"- **{mo.name}**{feed_tag}{tag_label}")
        with st.expander(f"📋 Filter Lists ({fl_count})"):
            for fl in st.session_state.filter_lists:
                feed_tag = f" `{fl.atlas_feed_id}`" if fl.atlas_feed_id else ""
                st.markdown(f"- **{fl.name}**{feed_tag}")
    else:
        st.caption("⚠️ Sightline data not loaded")

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # External feed management
    st.markdown('<div class="section-label">External Feeds</div>', unsafe_allow_html=True)

    records = st.session_state.feed_records
    feed_configs = fs.to_feed_configs(records)

    for i, rec in enumerate(records):
        age = fi._cache.age_minutes(rec.name)
        if age is None:
            status_html = '<span class="feed-status-aged">not fetched</span>'
        elif age > 60:
            status_html = f'<span class="feed-status-err">stale — {age:.0f}m ago ⚠</span>'
        elif age > 45:
            status_html = f'<span class="feed-status-aged">{age:.0f}m ago</span>'
        else:
            status_html = f'<span class="feed-status-ok">{age:.0f}m ago</span>'

        col1, col2 = st.columns([0.08, 0.92])
        with col1:
            enabled = st.checkbox(
                f"Enable {rec.name}",
                value=rec.enabled,
                key=f"feed_en_{i}",
                label_visibility="collapsed",
            )
            if enabled != rec.enabled:
                st.session_state.feed_records = fs.toggle_feed(records, rec.name, enabled)
                st.rerun()
        with col2:
            st.markdown(
                f'<div style="font-size:12px;line-height:1.3;padding-top:4px;">'
                f'{rec.name}<br>{status_html}</div>',
                unsafe_allow_html=True
            )

    st.markdown("")
    if st.button("Prefetch All Feeds", width='stretch'):
        enabled_cfgs = [c for c in feed_configs if c.enabled]
        if enabled_cfgs:
            prog = st.progress(0, text="Prefetching...")
            for idx, cfg_f in enumerate(enabled_cfgs):
                fi.fetch_feed(cfg_f)
                prog.progress((idx + 1) / len(enabled_cfgs), text=f"Fetching: {cfg_f.name}")
            prog.empty()
            st.success(f"Prefetched {len(enabled_cfgs)} feeds")

    if st.button("Clear Feed Cache", width='stretch'):
        fi.invalidate_all_caches(feed_configs)
        st.success("Cache cleared")

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    # ── Add custom feed ───────────────────────────────────────────────────────
    with st.expander("➕ Add Custom Feed"):
        cf_name    = st.text_input("Feed name", key="cf_name")
        cf_url     = st.text_input("URL", key="cf_url")
        cf_cat     = st.text_input("Category", value="Custom", key="cf_cat")
        cf_desc    = st.text_input("Description", key="cf_desc")
        cf_env_var = st.text_input(
            "Auth .env key (optional)",
            key="cf_env_var",
            placeholder="e.g. FEED_AUTH_MYFEED",
            help="Add the auth value to your .env file under this key name. "
                 "The key header defaults to Authorization; add FEED_AUTH_MYFEED_HEADER=Key to override.",
        )
        if st.button("Add Feed", key="btn_add_feed"):
            if cf_name and cf_url:
                new_rec = fs.FeedRecord(
                    name=cf_name, url=cf_url, feed_type="mixed",
                    category=cf_cat, description=cf_desc,
                    auth_env_var=cf_env_var, builtin=False,
                )
                st.session_state.feed_records = fs.add_custom_feed(
                    st.session_state.feed_records, new_rec
                )
                st.success(f"Added and saved: {cf_name}")
                st.rerun()
            else:
                st.error("Name and URL are required")

    # ── Edit / delete custom feeds ────────────────────────────────────────────
    custom_recs = [r for r in st.session_state.feed_records if not r.builtin]
    if custom_recs:
        with st.expander(f"✏️ Edit / Delete Custom Feeds ({len(custom_recs)})"):
            edit_name = st.selectbox(
                "Select feed", options=[r.name for r in custom_recs], key="edit_feed_sel"
            )
            rec = next(r for r in custom_recs if r.name == edit_name)

            e_url     = st.text_input("URL",         value=rec.url,         key="e_url")
            e_cat     = st.text_input("Category",    value=rec.category,    key="e_cat")
            e_desc    = st.text_input("Description", value=rec.description, key="e_desc")
            e_env_var = st.text_input(
                "Auth .env key", value=rec.auth_env_var, key="e_env_var",
                help="Leave blank for no auth. Value is read from your .env file at runtime.",
            )

            col_save, col_del = st.columns(2)
            with col_save:
                if st.button("Save Changes", key="btn_save_feed", width="stretch"):
                    st.session_state.feed_records = fs.update_feed(
                        st.session_state.feed_records, edit_name,
                        url=e_url, category=e_cat,
                        description=e_desc, auth_env_var=e_env_var,
                    )
                    fi._cache.invalidate(edit_name)
                    st.success("Saved")
                    st.rerun()
            with col_del:
                if st.button("🗑 Delete", key="btn_del_feed", width="stretch"):
                    st.session_state.feed_records = fs.delete_custom_feed(
                        st.session_state.feed_records, edit_name
                    )
                    fi._cache.invalidate(edit_name)
                    st.success(f"Deleted: {edit_name}")
                    st.rerun()


# ── Main content ──────────────────────────────────────────────────────────────
st.markdown("""
<div class="ti-header">
  <div class="ti-header-icon">🛡</div>
  <div>
    <div class="ti-header-title">Threat Intel Enrichment</div>
    <div class="ti-header-sub">Sightline Security MOs · Filter Lists · External Feeds</div>
  </div>
</div>
""", unsafe_allow_html=True)

# Alert ID input
col_input, col_btn = st.columns([0.75, 0.25])
with col_input:
    alert_id = st.text_input(
        "Alert ID",
        placeholder="Enter Sightline alert ID...",
        label_visibility="collapsed",
        key="alert_id_input",
    )
with col_btn:
    run = st.button("Enrich Alert", width='stretch')


# ── Enrichment logic ──────────────────────────────────────────────────────────
def run_enrichment(alert_id: str, cfg: sl.SightlineConfig):
    """Full enrichment pipeline. Returns results dict."""
    results = {
        "alert_id": alert_id,
        "source_ips": [],
        "ip_results": {},
        "errors": [],
        "timing": {},
    }

    t0 = time.time()

    # 1. Fetch source IPs
    ips, msg = sl.fetch_alert_source_ips(cfg, alert_id)
    results["source_ips"] = ips
    if not ips:
        results["errors"].append(f"No source IPs: {msg}")
        return results
    results["timing"]["fetch_ips"] = time.time() - t0

    mos = st.session_state.mos
    filter_lists = st.session_state.filter_lists
    active_feeds = [c for c in fs.to_feed_configs(st.session_state.feed_records) if c.enabled]

    # 2. Per-IP enrichment
    for ip in ips:
        ip_result = {
            "ip": ip,
            "mo_hits": [],
            "fl_hits": [],
            "feed_hits": {},
            "total_hits": 0,
        }

        # Sightline Security MO correlation
        if mos:
            ip_result["mo_hits"] = sl.correlate_ip_with_mos(ip, mos)

        # Filter List correlation
        if filter_lists:
            ip_result["fl_hits"] = sl.correlate_ip_with_filter_lists(ip, filter_lists)

        # External feeds
        if active_feeds:
            ip_result["feed_hits"] = fi.check_ip_all_feeds(ip, active_feeds)

        # Total hit count
        ip_result["total_hits"] = (
            len(ip_result["mo_hits"])
            + len(ip_result["fl_hits"])
            + sum(1 for v in ip_result["feed_hits"].values() if v["hit"])
        )

        results["ip_results"][ip] = ip_result

    results["timing"]["total"] = time.time() - t0
    return results


if run and alert_id:
    if not st.session_state.intel_loaded:
        st.warning("⚠️ Sightline data not loaded. Load it from the sidebar first, or results will only include external feeds.")

    cfg = get_sl_config()
    if not cfg.is_valid():
        st.error("Enter Sightline host and API token in the sidebar first.")
        st.stop()
    with st.spinner(f"Enriching alert {alert_id}..."):
        results = run_enrichment(alert_id, cfg)
        st.session_state.results = results
        st.session_state.last_alert_id = alert_id


# ── Results display ───────────────────────────────────────────────────────────
if st.session_state.results:
    res = st.session_state.results
    ip_results = res["ip_results"]
    source_ips = res["source_ips"]

    if res["errors"]:
        for err in res["errors"]:
            st.error(err)

    if not source_ips:
        st.info("No source IPs found for this alert.")
    else:
        # Summary stats
        total_ips = len(source_ips)
        critical   = sum(1 for r in ip_results.values() if r["total_hits"] >= 3)
        flagged    = sum(1 for r in ip_results.values() if 0 < r["total_hits"] < 3)
        clean      = sum(1 for r in ip_results.values() if r["total_hits"] == 0)
        timing     = res["timing"].get("total", 0)

        # Clickable stat chips — each is a styled markdown card + native Streamlit button
        chip_c1, chip_c2, chip_c3, chip_c4, chip_c5 = st.columns(5)

        def stat_chip(col, count, label, color_cls, filter_val, btn_key):
            with col:
                active = st.session_state.active_filter == filter_val
                border = "2px solid var(--accent-cyan)" if active else "1px solid var(--border)"
                st.markdown(
                    f'''<div style="background:var(--bg-panel);border:{border};
                    border-radius:8px;padding:10px 18px;margin-bottom:4px;">
                    <div class="val {color_cls}">{count}</div>
                    <div class="lbl">{label}</div></div>''',
                    unsafe_allow_html=True,
                )
                if filter_val and st.button(
                    f"Filter: {label}", key=btn_key, width="stretch"
                ):
                    st.session_state.active_filter = filter_val
                    st.rerun()

        stat_chip(chip_c1, total_ips, "Source IPs",      "val-cyan",  "All IPs",               "chip_all")
        stat_chip(chip_c2, critical,  "Critical (3+ hits)", "val-red",  "Critical only",         "chip_critical")
        stat_chip(chip_c3, flagged,   "Flagged (1-2 hits)", "val-amber","Flagged & Critical only","chip_flagged")
        stat_chip(chip_c4, clean,     "No Hits",           "val-green", "No Hits",               "chip_clean")

        with chip_c5:
            st.markdown(
                f'''<div style="background:var(--bg-panel);border:1px solid var(--border);
                border-radius:8px;padding:10px 18px;margin-bottom:4px;">
                <div class="val val-plain">{timing:.1f}s</div>
                <div class="lbl">Enrichment Time</div></div>''',
                unsafe_allow_html=True,
            )

        # Sort IPs by hit count descending
        sorted_ips = sorted(
            source_ips,
            key=lambda ip: ip_results.get(ip, {}).get("total_hits", 0),
            reverse=True,
        )

        active_feeds = [c for c in fs.to_feed_configs(st.session_state.feed_records) if c.enabled]
        mos = st.session_state.mos
        all_fls = st.session_state.filter_lists

        # Tab views — matrix replaced with card list, detail folded in
        tab_results, tab_export = st.tabs(["🔍 Results", "📋 Export"])

        # ── Tab 1: Results (card per IP) ──────────────────────────────────────
        with tab_results:

            # Filter driven by chip buttons; also show current filter label
            show_filter = st.session_state.active_filter
            if show_filter != "All IPs":
                if st.button(f"✕  Clear filter: {show_filter}", key="clear_filter"):
                    st.session_state.active_filter = "All IPs"
                    st.rerun()
            st.markdown(
                '<div style="font-size:12px;color:var(--text-muted);padding:4px 0 12px 0;">'
                'Flagged IPs show full hit detail · Clean IPs are collapsed</div>',
                unsafe_allow_html=True,
            )

            # Apply filter
            def passes_filter(ip):
                hits = ip_results.get(ip, {}).get("total_hits", 0)
                if show_filter == "Critical only":
                    return hits >= 3
                elif show_filter == "Flagged & Critical only":
                    return hits >= 1
                elif show_filter == "No Hits":
                    return hits == 0
                return True

            display_ips = [ip for ip in sorted_ips if passes_filter(ip)]

            if not display_ips:
                st.info("No IPs match the current filter.")

            for ip in display_ips:
                r = ip_results.get(ip, {})
                total     = r.get("total_hits", 0)
                mo_hits   = r.get("mo_hits", [])
                fl_hits   = r.get("fl_hits", [])
                feed_hits = r.get("feed_hits", {})
                ext_hits  = {k: v for k, v in feed_hits.items() if v["hit"]}

                if total >= 3:
                    border_color = "var(--red)"
                    badge_cls    = "score-critical"
                    badge_txt    = "CRITICAL"
                elif total >= 1:
                    border_color = "var(--amber)"
                    badge_cls    = "score-high"
                    badge_txt    = "FLAGGED"
                else:
                    border_color = "var(--border)"
                    badge_cls    = "score-clean"
                    badge_txt    = "CLEAN"

                if total == 0:
                    # Clean IP — single compact line, no expander
                    st.markdown(
                        f'<div style="display:flex;align-items:center;gap:12px;'
                        f'padding:8px 14px;border:1px solid var(--border);'
                        f'border-radius:8px;margin-bottom:6px;'
                        f'background:var(--bg-panel-alt);">'
                        f'<span class="ip-cell" style="min-width:140px;">{ip}</span>'
                        f'<span class="score-badge {badge_cls}">{badge_txt}</span>'
                        f'<span style="font-size:12px;color:var(--text-dim);">'
                        f'No matches across all intel sources</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
                else:
                    # Flagged IP — expander with full hit detail, open by default
                    hit_summary = []
                    if mo_hits:
                        hit_summary.append(f"{len(mo_hits)} MO")
                    if fl_hits:
                        hit_summary.append(f"{len(fl_hits)} filter list")
                    if ext_hits:
                        hit_summary.append(f"{len(ext_hits)} external")
                    summary_str = " · ".join(hit_summary)

                    with st.expander(
                        f"🔴  {ip}   —   {badge_txt}   ({summary_str})",
                        expanded=True,
                    ):
                        # ── MO hits ──────────────────────────────────────────
                        if mo_hits:
                            st.markdown(
                                '<div style="font-size:11px;font-weight:600;'
                                'text-transform:uppercase;letter-spacing:0.6px;'
                                'color:var(--text-muted);margin-bottom:6px;">'
                                'Security Managed Objects</div>',
                                unsafe_allow_html=True,
                            )
                            for hit in mo_hits:
                                feed_tag = (
                                    f'<span class="hit-feed">{hit["atlas_feed_id"]}</span>'
                                    if hit.get("atlas_feed_id") else ""
                                )
                                desc = hit.get("description", "")
                                desc_html = f'<div class="hit-desc">{desc}</div>' if desc else ""
                                src = hit.get("source_tag", "")
                                src_html = (
                                    '<div class="hit-desc" style="color:var(--amber);">'
                                    'Known DDoS Sources MO</div>'
                                    if src == "known_ddos_sources" else ""
                                )
                                st.markdown(
                                    f'<div class="hit-item">'
                                    f'<div class="hit-icon">🔴</div>'
                                    f'<div>'
                                    f'<div class="hit-name">{hit["name"]} {feed_tag}</div>'
                                    f'{src_html}'
                                    f'{desc_html}'
                                    f'</div></div>',
                                    unsafe_allow_html=True,
                                )

                        # ── Filter List hits ──────────────────────────────
                        if fl_hits:
                            st.markdown(
                                '<div style="font-size:11px;font-weight:600;'
                                'text-transform:uppercase;letter-spacing:0.6px;'
                                'color:var(--text-muted);margin:10px 0 6px 0;">'
                                'Filter Lists</div>',
                                unsafe_allow_html=True,
                            )
                            for hit in fl_hits:
                                feed_tag = (
                                    f'<span class="hit-feed" style="margin-left:8px;">{hit["atlas_feed_id"]}</span>'
                                    if hit.get("atlas_feed_id") else ""
                                )
                                desc = hit.get("description", "")
                                desc_html = f'<div class="hit-desc">{desc}</div>' if desc else ""
                                st.markdown(
                                    f'<div class="hit-item">'
                                    f'<div class="hit-icon">🔴</div>'
                                    f'<div>'
                                    f'<div class="hit-name">{hit["name"]}{feed_tag}</div>'
                                    f'{desc_html}'
                                    f'</div></div>',
                                    unsafe_allow_html=True,
                                )

                        # ── External feed hits ────────────────────────────────
                        if ext_hits:
                            st.markdown(
                                '<div style="font-size:11px;font-weight:600;'
                                'text-transform:uppercase;letter-spacing:0.6px;'
                                'color:var(--text-muted);margin:10px 0 6px 0;">'
                                'External Feeds</div>',
                                unsafe_allow_html=True,
                            )
                            for fname, fdata in ext_hits.items():
                                st.markdown(
                                    f'<div class="hit-item">'
                                    f'<div class="hit-icon">🟡</div>'
                                    f'<div>'
                                    f'<div class="hit-name">{fname}'
                                    f'<span class="hit-feed" style="margin-left:8px;">'
                                    f'{fdata.get("category","")}</span></div>'
                                    f'<div class="hit-desc">{fdata.get("description","")}</div>'
                                    f'</div></div>',
                                    unsafe_allow_html=True,
                                )

        # ── Tab 2: Export ────────────────────────────────────────────────────
        with tab_export:
            st.markdown('<div class="section-label">Export Results</div>', unsafe_allow_html=True)

            export_rows = []
            for ip in sorted_ips:
                r = ip_results.get(ip, {})
                mo_names_hit  = [h["name"] for h in r.get("mo_hits", [])]
                fl_names_hit  = [h["name"] for h in r.get("fl_hits", [])]
                ext_hits = [
                    f"{fn} ({fd['category']})"
                    for fn, fd in r.get("feed_hits", {}).items()
                    if fd["hit"]
                ]
                total = r.get("total_hits", 0)
                if total >= 3:
                    verdict = "CRITICAL"
                elif total >= 1:
                    verdict = "FLAGGED"
                else:
                    verdict = "CLEAN"

                export_rows.append({
                    "Alert ID": res["alert_id"],
                    "Source IP": ip,
                    "Verdict": verdict,
                    "Total Hits": total,
                    "MO Hits": "; ".join(mo_names_hit),
                    "Filter List Hits": "; ".join(fl_names_hit),
                    "External Feed Hits": "; ".join(ext_hits),
                })

            df = pd.DataFrame(export_rows)
            st.dataframe(df, width='stretch', hide_index=True)

            csv = df.to_csv(index=False)
            st.download_button(
                "Download CSV",
                data=csv,
                file_name=f"threat_intel_{res['alert_id']}.csv",
                mime="text/csv",
            )
