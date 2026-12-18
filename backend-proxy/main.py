import csv
import hashlib
import json
import io
import ipaddress
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import asyncio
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
