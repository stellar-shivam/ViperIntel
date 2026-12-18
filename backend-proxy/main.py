import csv
import hashlib
import json
import io
import ipaddress
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import asyncio
from collections import Counter
import time

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, UploadFile, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from opensearchpy import AsyncOpenSearch, NotFoundError, helpers

load_dotenv()  # Reads backend-proxy/.env

OS_HOST = os.getenv("OPENSEARCH_HOST", "localhost")
OS_PORT = int(os.getenv("OPENSEARCH_PORT", "9200"))
OS_USER = os.getenv("OPENSEARCH_USER", "admin")
OS_PASS = os.getenv("OPENSEARCH_PASSWORD", "")
OS_INDEX = os.getenv("OPENSEARCH_INDEX", "threat-intel-ips")
GH_TOKEN = os.getenv("GITHUB_TOKEN", "")
REPO = "criminalip/C2-Daily-Feed"
SYNC_INTERVAL_SECONDS = 6 * 60 * 60  # 6 hours
HISTORY_INDEX = "scan-history"
VT_API_KEY = os.getenv("VT_API_KEY", "")
THREATFOX_API_KEY = os.getenv("THREATFOX_API_KEY", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 1. Start shared clients
    app.state.http_client = httpx.AsyncClient(timeout=30.0)
    app.state.os_client = AsyncOpenSearch(
        hosts=[{"host": OS_HOST, "port": OS_PORT}],
        http_auth=(OS_USER, OS_PASS),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
    )

    # 2. Start background sync task
    sync_task = asyncio.create_task(auto_sync_loop(app))

    # 3. Hand control back to FastAPI (server runs here)
    yield

    # 4. Clean shutdown when you press Ctrl+C
    sync_task.cancel()
    try:
        await sync_task
    except asyncio.CancelledError:
        pass
    await app.state.http_client.aclose()
    await app.state.os_client.close()


app = FastAPI(title="Threat Intel Proxy API", version="0.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:8000",
    ],
    allow_methods=["GET", "POST"],
)


@app.get("/health")
async def health():
    return {"status": "ok", "opensearch": await app.state.os_client.ping()}



def parse_csv_rows(raw_text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(raw_text))
    records: list[dict] = []
    for row in reader:
        ip = (row.get("IP") or "").strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue

        score = (row.get("Score(Inbound/Outbound)") or "").strip()
        parts = score.split("/")
        records.append({
            "ip": ip,
            "target_c2": (row.get("Target C2") or "").strip(),
            "open_ports": (row.get("OpenPorts") or "").strip(),
            "score": score,
            "score_inbound": parts[0].strip() if len(parts) > 0 else "",
            "score_outbound": parts[1].strip() if len(parts) > 1 else "",
            "country": (row.get("Country") or "").strip().lower(),
            "scan_time": (row.get("Scan Time") or "").strip() or None,
        })
    return records


# 1. Instant OpenSearch IP Lookup
@app.get("/check/ip/{ip}")
async def check_ip_reputation(ip: str):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "Invalid IP address")
    now_epoch = int(time.time())
    source = "opensearch"

    try:
        # 1. Check local threat-intel-ips cache first
        res = await app.state.os_client.get(index=OS_INDEX, id=ip)
        data = res["_source"]
        malicious = data.get("malicious", True)
        verdict = data.get("verdict", "harmful" if malicious else "clean")
        flags = data.get("flags", 3 if malicious else 0)
    except NotFoundError:
        # 2. Fall back to VirusTotal, ThreatFox, and OTX in parallel
        vt_data, tf_data, otx_data = await asyncio.gather(
            vt_lookup_ip(ip),
            threatfox_lookup(ip, is_hash=False),
            otx_lookup_ip(ip),
        )
        verdict, flags, malicious = calculate_verdict(vt_data, tf_data, otx_data)

        if vt_data or tf_data or otx_data:
            source = "multi_source"
            data = {
                "ip": ip,
                "verdict": verdict,
                "flags": flags,
                "malicious": malicious,
                "virustotal": vt_data,
                "threatfox": tf_data,
                "otx": otx_data,
                "source": "multi_source",
                "first_seen": now_epoch,
                "last_seen": now_epoch,
            }
        else:
            source = "manual_search"
            data = {
                "ip": ip,
                "verdict": "clean",
                "flags": 0,
                "malicious": False,
                "source": "manual_search",
                "first_seen": now_epoch,
                "last_seen": now_epoch,
            }

        # 3. Cache result into threat-intel-ips
        await app.state.os_client.index(
            index=OS_INDEX,
            id=ip,
            body=data,
            refresh=True,
        )

    # 4. Log search event in scan-history
    await app.state.os_client.index(
        index=HISTORY_INDEX,
        body={
            "type": "ip",
            "value": ip,
            "verdict": verdict,
            "flags": flags,
            "malicious": malicious,
            "source": source,
            "timestamp": now_epoch,
            "snapshot": json.dumps(data),
        },
        refresh=True,
    )

    return {
        "ip": ip,
        "verdict": verdict,
        "flags": flags,
        "malicious": malicious,
        "source": source,
        "data": data,
        "timestamp": now_epoch,
    }

# 2. On-Demand GitHub C2 Feed Sync -> OpenSearch
@app.post("/feeds/sync")
async def sync_feeds():
    headers = {"Accept": "application/vnd.github+json"}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"

    res = await app.state.http_client.get(
        f"https://api.github.com/repos/{REPO}/contents",
        headers=headers,
    )
    res.raise_for_status()
    csv_files = [
        e for e in res.json()
        if e["type"] == "file" and e["name"].endswith(".csv")
    ]
    latest = csv_files[-1]

    raw_res = await app.state.http_client.get(latest["download_url"])
    raw_res.raise_for_status()
    rows = parse_csv_rows(raw_res.text)

    now = datetime.now(timezone.utc).isoformat()
    actions = [
        {
            "_op_type": "update",
            "_index": OS_INDEX,
            "_id": rec["ip"],
            "doc": {**rec, "source": "criminalip_c2", "last_seen": now},
            "upsert": {**rec, "source": "criminalip_c2", "first_seen": now, "last_seen": now},
        }
        for rec in rows
    ]
    success, _ = await helpers.async_bulk(app.state.os_client, actions, refresh=True)
    return {
        "status": "synced",
        "file": latest["name"],
        "fetched": len(rows),
        "stored": success,
    }


async def otx_lookup_file_hash(sha256_hash: str) -> dict | None:
    if not OTX_API_KEY:
        return None
    res = await app.state.http_client.get(
        f"https://otx.alienvault.com/api/v1/indicators/file/{sha256_hash}/general",
        headers={"X-OTX-API-KEY": OTX_API_KEY},
    )
    if res.status_code != 200:
        return None
    pulse_count = res.json().get("pulse_info", {}).get("count", 0)
    return {"malicious": pulse_count > 0, "pulse_count": pulse_count}


@app.post("/scan/file")
async def upload_file(file: UploadFile = File(...)):
    digest = hashlib.sha256()
    size = 0
    while chunk := await file.read(1024 * 1024):
        digest.update(chunk)
        size += len(chunk)
    return await scan_digest(digest.hexdigest(), file.filename, size)


@app.post("/scan/hash/{digest}")
async def scan_hash(digest: str):
    if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
        raise HTTPException(400, "Invalid SHA-256 hash")
    return await scan_digest(digest.lower(), None, None)


async def scan_digest(sha256_hash: str, filename: str | None, size: int | None):

    vt_data, tf_data, otx_data = await asyncio.gather(
        vt_lookup_file_hash(sha256_hash),
        threatfox_lookup(sha256_hash, is_hash=True),
        otx_lookup_file_hash(sha256_hash),
    )
    verdict, flags, malicious = calculate_verdict(vt_data, tf_data, otx_data)
    record = {
        "type": "file",
        "filename": filename,
        "size_bytes": size,
        "sha256": sha256_hash,
        "verdict": verdict,
        "flags": flags,
        "malicious": malicious,
        "source": "multi_source" if any((vt_data, tf_data, otx_data)) else "hash_only",
        "timestamp": int(time.time()),
    }
    providers = {"virustotal": vt_data, "threatfox": tf_data, "otx": otx_data}
    await app.state.os_client.index(
        index=HISTORY_INDEX,
        body={**record, "snapshot": json.dumps(providers)},
        refresh=True,
    )
    return {
        **record,
        "vt_stats": vt_data["vt_stats"] if vt_data else None,
        **providers,
    }


async def auto_sync_loop(app: FastAPI):
    while True:
        try:
            result = await sync_feeds()
            print(f"[auto-sync] {result}", flush=True)
        except Exception as exc:
            print(f"[auto-sync] failed: {exc}", flush=True)
        await asyncio.sleep(SYNC_INTERVAL_SECONDS)

@app.get("/providers")
async def provider_status():
    return [{"label": name, "configured": bool(key)} for name, key in (
        ("VirusTotal", VT_API_KEY), ("ThreatFox", THREATFOX_API_KEY),
        ("AlienVault OTX", OTX_API_KEY), ("GitHub", GH_TOKEN),
    )]


def history_record(hit):
    item = {**hit["_source"], "id": hit["_id"]}
    if "snapshot" in item:
        item["data"] = json.loads(item.pop("snapshot"))
    return item


@app.get("/history/{record_id}")
async def history_by_id(record_id: str):
    try:
        hit = await app.state.os_client.get(index=HISTORY_INDEX, id=record_id)
    except NotFoundError:
        raise HTTPException(404, "Scan not found")
    return history_record(hit)


@app.get("/history")
async def get_scan_history(
    limit: int = Query(20, ge=1, le=10000),
    q: str = Query("", max_length=256),
    ioc_type: str = "",
    offset: int = Query(0, ge=0),
    start: int | None = None,
    end: int | None = None,
):
    """Filter by inclusive start and exclusive end in Unix seconds."""
    if start is not None and end is not None and start >= end:
        raise HTTPException(400, "End must follow start")
    if offset + limit > 10000:
        raise HTTPException(400, "Narrow the date range to view more records")
    bounds = {}
    if start is not None:
        bounds["gte"] = start
    if end is not None:
        bounds["lt"] = end
    body = {
        "size": limit,
        "from": offset,
        "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}],
    }
    filters = []
    if bounds:
        filters.append({"range": {"timestamp": {**bounds, "format": "epoch_second"}}})
    if ioc_type:
        filters.append({"match": {"type": "file" if ioc_type == "sha256" else ioc_type}})
    if q:
        filters.append({"multi_match": {
            "query": q, "fields": ["value", "filename", "sha256"], "type": "phrase_prefix"
        }})
    if filters:
        body["query"] = {"bool": {"filter": filters}}
    res = await app.state.os_client.search(index=HISTORY_INDEX, body=body)
    hits = res["hits"]
    items = [history_record(hit) for hit in hits["hits"]]
    return {"count": len(items), "total": hits["total"]["value"], "items": items}


def _parse_epoch_seconds(value) -> int | None:
    """Normalize integer seconds, milliseconds, or ISO/datetime strings into Unix seconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = int(value)
        return ts // 1000 if ts > 100_000_000_000 else ts
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit():
            ts = int(s)
            return ts // 1000 if ts > 100_000_000_000 else ts
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp())
            except ValueError:
                continue
    return None


def _classify_ip_doc(doc: dict) -> str:
    """Return normalized verdict (harmful, suspicious, low_risk, clean) for an IP doc."""
    verdict = (doc.get("verdict") or "").strip().lower()
    if verdict in ("harmful", "suspicious", "low_risk", "clean"):
        return verdict
    if doc.get("source") == "criminalip_c2":
        scores = f"{doc.get('score_inbound', '')} {doc.get('score_outbound', '')} {doc.get('score', '')}".lower()
        if "moderate" in scores or "medium" in scores:
            return "suspicious"
        return "harmful"
    if doc.get("malicious") is True:
        return "harmful"
    if doc.get("malicious") is False:
        return "clean"
    return "clean"


def _classify_history_doc(doc: dict) -> str:
    """Return normalized verdict for a scan-history document."""
    verdict = (doc.get("verdict") or "").strip().lower()
    if verdict in ("harmful", "suspicious", "low_risk", "clean"):
        return verdict
    if doc.get("malicious") is True:
        return "harmful"
    return "clean"


async def _fetch_all_docs(client: AsyncOpenSearch, index_name: str, size: int = 5000) -> list[dict]:
    """Fetch documents from an OpenSearch index, returning [] if the index does not exist."""
    try:
        res = await client.search(
            index=index_name,
            body={"size": size, "track_total_hits": True},
        )
        return [{"_id": hit["_id"], **hit["_source"]} for hit in res["hits"]["hits"]]
    except NotFoundError:
        return []


@app.get("/dashboard")
async def get_dashboard(range: str = Query("30d", pattern="^(24h|7d|30d|all)$")):
    """Aggregate OpenSearch IP intelligence and scan history for the threat dashboard."""
    now = int(time.time())
    window_seconds = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "all": None}[range]
    cutoff = (now - window_seconds) if window_seconds else None

    ip_docs_all, history_docs_all = await asyncio.gather(
        _fetch_all_docs(app.state.os_client, OS_INDEX),
        _fetch_all_docs(app.state.os_client, HISTORY_INDEX),
    )

    def _in_window(ts: int | None) -> bool:
        return cutoff is None or (ts is not None and ts >= cutoff)

    # Filter scan-history by window
    history_docs = []
    history_by_indicator: dict[str, str] = {}
    for doc in history_docs_all:
        ts = _parse_epoch_seconds(doc.get("timestamp"))
        ind = doc.get("value") or doc.get("sha256") or doc.get("filename") or ""
        if ind and ind not in history_by_indicator:
            history_by_indicator[ind] = doc["_id"]
        if _in_window(ts):
            history_docs.append({**doc, "_ts": ts or 0})
    history_docs.sort(key=lambda d: d["_ts"], reverse=True)

    # Normalize & filter cached IP docs by window
    ip_docs = []
    for doc in ip_docs_all:
        ts = (
            _parse_epoch_seconds(doc.get("scan_time"))
            or _parse_epoch_seconds(doc.get("last_seen"))
            or _parse_epoch_seconds(doc.get("first_seen"))
        )
        if _in_window(ts):
            ip_docs.append({**doc, "_ts": ts or 0})
    ip_docs.sort(key=lambda d: d["_ts"], reverse=True)

    # 1. Verdict breakdown (across cached IPs + file scans so C2 feed + scans are unified)
    verdict_counts = Counter({"harmful": 0, "suspicious": 0, "low_risk": 0, "clean": 0})
    scan_verdict_counts = Counter({"harmful": 0, "suspicious": 0, "low_risk": 0, "clean": 0})
    for doc in ip_docs:
        verdict_counts[_classify_ip_doc(doc)] += 1
    for doc in history_docs:
        v = _classify_history_doc(doc)
        scan_verdict_counts[v] += 1
        if doc.get("type") == "file":
            verdict_counts[v] += 1

    # 2. Hosts by Country (from threat-intel-ips, fallback to virustotal.country)
    country_counts: Counter[str] = Counter()
    for doc in ip_docs:
        country = (doc.get("country") or (doc.get("virustotal") or {}).get("country") or "").strip().upper()
        if country:
            country_counts[country] += 1
    hosts_by_country = [{"country": code, "count": cnt} for code, cnt in country_counts.most_common(8)]

    # 3. Most Severe Indicators (harmful/suspicious first, newest first)
    severity_rank = {"harmful": 3, "suspicious": 2, "low_risk": 1, "clean": 0}
    cached_ip_verdicts = {
        doc.get("ip"): _classify_ip_doc(doc)
        for doc in ip_docs
        if doc.get("ip")
    }
    severe_candidates = []
    seen_indicators = set()
    for doc in ip_docs:
        verdict = _classify_ip_doc(doc)
        if verdict not in ("harmful", "suspicious"):
            continue
        ind = doc.get("ip") or ""
        if not ind or ind in seen_indicators:
            continue
        seen_indicators.add(ind)
        country = (doc.get("country") or (doc.get("virustotal") or {}).get("country") or "").upper()
        target_c2 = doc.get("target_c2") or ""
        as_owner = doc.get("as_owner") or (doc.get("virustotal") or {}).get("as_owner") or ""
        subtitle = " · ".join(p for p in (target_c2 or as_owner, country) if p) or (doc.get("source") or "cached")
        severe_candidates.append({
            "id": history_by_indicator.get(ind),
            "indicator": ind,
            "type": "ip",
            "verdict": verdict,
            "severity": "Critical" if verdict == "harmful" else "High",
            "country": country,
            "subtitle": subtitle,
            "source": doc.get("source") or "opensearch",
            "timestamp": doc["_ts"],
        })
    for doc in history_docs:
        verdict = _classify_history_doc(doc)
        if verdict not in ("harmful", "suspicious"):
            continue
        ind = doc.get("value") or doc.get("filename") or doc.get("sha256") or ""
        if not ind or ind in seen_indicators:
            continue
        if doc.get("type") != "file" and ind in cached_ip_verdicts and cached_ip_verdicts[ind] not in ("harmful", "suspicious"):
            continue
        seen_indicators.add(ind)
        severe_candidates.append({
            "id": doc["_id"],
            "indicator": ind,
            "type": "file" if doc.get("type") == "file" else "ip",
            "verdict": verdict,
            "severity": "Critical" if verdict == "harmful" else "High",
            "country": "",
            "subtitle": f"{doc.get('flags', 0)}/3 flags · {doc.get('source', 'scan')}",
            "source": doc.get("source") or "scan",
            "timestamp": doc["_ts"],
        })
    severe_candidates.sort(key=lambda x: (severity_rank.get(x["verdict"], 0), x["timestamp"]), reverse=True)
    severe_indicators = severe_candidates[:8]

    # 4. C2 Feed & Provider Intel stream
    intel_feed = []
    for doc in ip_docs[:12]:
        src = doc.get("source") or "opensearch"
        country = (doc.get("country") or (doc.get("virustotal") or {}).get("country") or "").upper()
        if src == "criminalip_c2":
            badge = "C2 FEED"
            badge_kind = "danger"
            target = doc.get("target_c2") or "Unknown C2"
            headline = f"{doc.get('ip')} · {target}"
            ports = doc.get("open_ports") or "—"
            score = doc.get("score") or "Critical"
            meta = f"SCORE: {score} · PORTS: {ports}" + (f" · {country}" if country else "")
        else:
            verdict = _classify_ip_doc(doc)
            badge = src.upper().replace("_", " ")
            badge_kind = "danger" if verdict == "harmful" else "warn" if verdict in ("suspicious", "low_risk") else "ok"
            as_owner = doc.get("as_owner") or (doc.get("virustotal") or {}).get("as_owner") or "Direct lookup"
            headline = f"{doc.get('ip')} · {as_owner}"
            tf_malware = (doc.get("threatfox") or {}).get("malware")
            otx_pulses = (doc.get("otx") or {}).get("pulse_count")
            extras = [f"VERDICT: {verdict.upper()}"]
            if tf_malware:
                extras.append(f"MALWARE: {tf_malware}")
            if otx_pulses is not None:
                extras.append(f"OTX PULSES: {otx_pulses}")
            if country:
                extras.append(country)
            meta = " · ".join(extras)
        intel_feed.append({
            "id": history_by_indicator.get(doc.get("ip", "")),
            "indicator": doc.get("ip") or "",
            "badge": badge,
            "badge_kind": badge_kind,
            "headline": headline,
            "meta": meta,
            "timestamp": doc["_ts"],
            "source": src,
        })

    # 5. Latest Scan Reports (from scan-history)
    latest_reports = []
    for doc in history_docs[:8]:
        is_file = doc.get("type") == "file"
        ind = doc.get("filename") or doc.get("value") or doc.get("sha256") or "Unknown"
        src = (doc.get("source") or "scan").upper().replace("_", " ")
        latest_reports.append({
            "id": doc["_id"],
            "indicator": ind,
            "type": "file" if is_file else "ip",
            "verdict": _classify_history_doc(doc),
            "flags": doc.get("flags"),
            "source": doc.get("source") or "scan",
            "category": f"{'FILE' if is_file else 'IP'} · {src}",
            "timestamp": doc["_ts"],
        })

    # 6. Top Threats (C2 Targets, Open Ports, Sources)
    c2_counts: Counter[str] = Counter()
    port_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    as_counts: Counter[str] = Counter()
    for doc in ip_docs:
        if doc.get("target_c2"):
            c2_counts[str(doc["target_c2"]).strip()] += 1
        tf_malware = (doc.get("threatfox") or {}).get("malware")
        if tf_malware:
            c2_counts[str(tf_malware).strip()] += 1
        raw_ports = str(doc.get("open_ports") or "").strip()
        if raw_ports:
            for p in raw_ports.replace(";", ",").split(","):
                p_clean = p.strip()
                if p_clean:
                    port_counts[f"Port {p_clean}"] += 1
        src = (doc.get("source") or "").strip()
        if src:
            source_counts[src] += 1
        as_owner = (doc.get("as_owner") or (doc.get("virustotal") or {}).get("as_owner") or "").strip()
        if as_owner:
            as_counts[as_owner] += 1

    # 7. Detections Over Time (bucketed by hour for 24h, else by day)
    bucket_fmt = "%Y-%m-%d %H:00" if range == "24h" else "%Y-%m-%d"
    label_fmt = "%H:%M" if range == "24h" else "%b %d"
    timeline_map: dict[str, dict[str, int]] = {}
    timeline_labels: dict[str, str] = {}

    def _add_timeline_point(ts: int, verdict: str):
        if ts <= 0:
            return
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        key = dt.strftime(bucket_fmt)
        if key not in timeline_map:
            timeline_map[key] = {"harmful": 0, "suspicious": 0, "low_risk": 0, "clean": 0}
            timeline_labels[key] = dt.strftime(label_fmt)
        timeline_map[key][verdict] += 1

    for doc in ip_docs:
        _add_timeline_point(doc["_ts"], _classify_ip_doc(doc))
    for doc in history_docs:
        _add_timeline_point(doc["_ts"], _classify_history_doc(doc))

    timeline = [
        {"bucket": key, "label": timeline_labels[key], **timeline_map[key]}
        for key in sorted(timeline_map.keys())[-14:]
    ]

    # 8. Top Flagged IPs & AS Owners (for 2-column ranked card)
    flagged_ips = []
    for doc in severe_candidates:
        if doc["type"] != "ip":
            continue
        flagged_ips.append({
            "id": doc["id"],
            "indicator": doc["indicator"],
            "country": doc["country"],
            "subtitle": doc["subtitle"],
            "verdict": doc["verdict"],
        })
        if len(flagged_ips) >= 6:
            break

    return {
        "range": range,
        "generated_at": now,
        "summary": {
            "total_ips": len(ip_docs),
            "total_scans": len(history_docs),
            "c2_feed_count": sum(1 for d in ip_docs if d.get("source") == "criminalip_c2"),
            "harmful_count": verdict_counts["harmful"],
            "unique_countries": len(country_counts),
            "unique_targets": len(c2_counts),
        },
        "verdict_breakdown": {
            "combined": {"total": sum(verdict_counts.values()), "counts": dict(verdict_counts)},
            "scans": {"total": sum(scan_verdict_counts.values()), "counts": dict(scan_verdict_counts)},
        },
        "hosts_by_country": hosts_by_country,
        "severe_indicators": severe_indicators,
        "intel_feed": intel_feed,
        "latest_reports": latest_reports,
        "top_threats": {
            "c2_targets": [{"name": k, "count": v} for k, v in c2_counts.most_common(10)],
            "open_ports": [{"name": k, "count": v} for k, v in port_counts.most_common(10)],
            "sources": [{"name": k, "count": v} for k, v in source_counts.most_common(10)],
        },
        "timeline": timeline,
        "top_actors": {
            "flagged_ips": flagged_ips,
            "as_owners": [{"name": k, "count": v} for k, v in as_counts.most_common(6)],
        },
    }


async def vt_lookup_ip(ip: str) -> dict | None:
    if not VT_API_KEY:
        return None
    res = await app.state.http_client.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VT_API_KEY},
    )
    if res.status_code != 200:
        return None

    attrs = res.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious_count = stats.get("malicious", 0)
    return {
        "ip": ip,
        "malicious": malicious_count >= 1,
        "vt_stats": stats,
        "country": (attrs.get("country") or "").lower(),
        "as_owner": attrs.get("as_owner", ""),
        "source": "virustotal",
        "last_seen": int(time.time()),
    }

async def vt_lookup_file_hash(sha256_hash: str) -> dict | None:
    if not VT_API_KEY:
        return None
    res = await app.state.http_client.get(
        f"https://www.virustotal.com/api/v3/files/{sha256_hash}",
        headers={"x-apikey": VT_API_KEY},
    )
    if res.status_code != 200:
        return None

    attrs = res.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious_count = stats.get("malicious", 0)
    suspicious_count = stats.get("suspicious", 0)
    return {
        "sha256": sha256_hash,
        "malicious": (malicious_count + suspicious_count) > 0,
        "vt_stats": stats,
        "source": "virustotal",
        "last_seen": int(time.time()),
    }

async def threatfox_lookup(term: str, is_hash: bool = False) -> dict | None:
    if not THREATFOX_API_KEY:
        return None
    payload = (
        {"query": "search_hash", "hash": term}
        if is_hash
        else {"query": "search_ioc", "search_term": term}
    )
    res = await app.state.http_client.post(
        "https://threatfox-api.abuse.ch/api/v1/",
        headers={"Auth-Key": THREATFOX_API_KEY},
        json=payload,
    )
    if res.status_code != 200:
        return None
    body = res.json()
    if body.get("query_status") != "ok" or not body.get("data"):
        return None
    return {
        "malicious": True,
        "matches": len(body["data"]),
        "malware": body["data"][0].get("malware_printable", ""),
        "threat_type": body["data"][0].get("threat_type", ""),
    }


async def otx_lookup_ip(ip: str) -> dict | None:
    if not OTX_API_KEY:
        return None
    res = await app.state.http_client.get(
        f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
        headers={"X-OTX-API-KEY": OTX_API_KEY},
    )
    if res.status_code != 200:
        return None
    pulse_count = res.json().get("pulse_info", {}).get("count", 0)
    return {
        "malicious": pulse_count > 0,
        "pulse_count": pulse_count,
    }

def calculate_verdict(vt_data: dict | None, tf_data: dict | None, otx_data: dict | None) -> tuple[str, int, bool]:
    flags = sum([
        bool(vt_data and vt_data.get("malicious")),
        bool(tf_data and tf_data.get("malicious")),
        bool(otx_data and otx_data.get("malicious")),
    ])
    if flags == 3:
        return "harmful", flags, True
    elif flags == 2:
        return "suspicious", flags, False
    elif flags == 1:
        return "low_risk", flags, False
    return "clean", flags, False
