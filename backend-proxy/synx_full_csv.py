import csv
import io
import ipaddress
import os
from datetime import datetime, timezone
import httpx
from dotenv import load_dotenv
from opensearchpy import OpenSearch, helpers

load_dotenv()  # Reads .env

REPO = "criminalip/C2-Daily-Feed"
API_URL = f"https://api.github.com/repos/{REPO}/contents"

OS_HOST = os.getenv("OPENSEARCH_HOST", "localhost")
OS_PORT = int(os.getenv("OPENSEARCH_PORT", "9200"))
OS_USER = os.getenv("OPENSEARCH_USER", "admin")
OS_PASS = os.getenv("OPENSEARCH_PASSWORD", "")
OS_INDEX = os.getenv("OPENSEARCH_INDEX", "threat-intel-ips")
GH_TOKEN = os.getenv("GITHUB_TOKEN", "")


def fetch_latest_csv_text() -> tuple[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"

    with httpx.Client(timeout=30.0) as client:
        res = client.get(API_URL, headers=headers)
        res.raise_for_status()
        entries = res.json()

        csv_files = [
            e for e in entries
            if e["type"] == "file" and e["name"].endswith(".csv")
        ]
        if not csv_files:
            raise RuntimeError("No .csv files found in repo root.")

        latest = csv_files[-1]
        print(f"Downloading: {latest['name']}")
        raw_res = client.get(latest["download_url"])
        raw_res.raise_for_status()
        return latest["name"], raw_res.text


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
        score_in = parts[0].strip() if len(parts) > 0 else ""
        score_out = parts[1].strip() if len(parts) > 1 else ""

        records.append({
            "ip": ip,
            "target_c2": (row.get("Target C2") or "").strip(),
            "open_ports": (row.get("OpenPorts") or "").strip(),
            "score": score,
            "score_inbound": score_in,
            "score_outbound": score_out,
            "country": (row.get("Country") or "").strip().lower(),
            "scan_time": (row.get("Scan Time") or "").strip() or None,
        })

    return records


def bulk_store_records(records: list[dict], source: str = "criminalip_c2") -> int:
    os_client = OpenSearch(
        hosts=[{"host": OS_HOST, "port": OS_PORT}],
        http_auth=(OS_USER, OS_PASS),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
    )

    now = datetime.now(timezone.utc).isoformat()
    actions = [
        {
            "_op_type": "update",
            "_index": OS_INDEX,
            "_id": rec["ip"],  # Deduplicates by IP
            "doc": {
                **rec,
                "source": source,
                "last_seen": now,
            },
            "upsert": {
                **rec,
                "source": source,
                "first_seen": now,
                "last_seen": now,
            },
        }
        for rec in records
    ]

    success, errors = helpers.bulk(os_client, actions, refresh=True)
    if errors:
        print(f"Warnings/errors during bulk insert: {len(errors)}")
    return success


if __name__ == "__main__":
    filename, raw_csv = fetch_latest_csv_text()
    rows = parse_csv_rows(raw_csv)
    print(f"Parsed {len(rows)} valid rows from {filename}.")
    stored = bulk_store_records(rows)
    print(f"Stored/updated {stored} records in OpenSearch index '{OS_INDEX}'.")
