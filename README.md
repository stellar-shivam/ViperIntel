# Threat Intelligence Proxy

Frontend → FastAPI → OpenSearch → [VirusTotal | ThreatFox | OTX]

IP checks use the OpenSearch cache first. On a miss, FastAPI queries all three providers concurrently. The GitHub C2 feed syncs at startup, every six hours and on demand. File uploads go to FastAPI, which sends only their SHA-256 hashes to providers. Both paths log results in scan-history.

Zero through three flags map to clean, low_risk, suspicious and harmful. Only harmful sets malicious to true. Missing results count as zero flags, so clean does not guarantee safety. C2 feed entries without scores default to harmful with three inferred flags.

## Local setup

Use Python 3.10+ and a running local HTTPS OpenSearch instance. From the project root, copy the template only for a new installation.

```sh
cp -n .env.example backend-proxy/.env
cd backend-proxy
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Fill in the host (localhost), port (9200), OpenSearch user and password, index (threat-intel-ips) and provider keys. The GitHub token is optional. Keep credentials in backend-proxy/.env.

Before starting the API, create both indexes on a fresh instance. These commands prompt for the password. Adjust the admin username and URL as needed. The backend and these commands skip certificate verification for local development.

```sh
curl -k -u admin -X PUT https://localhost:9200/threat-intel-ips -H 'Content-Type: application/json' -d '{
  "mappings":{"properties":{
    "ip":{"type":"ip"},
    "first_seen":{"type":"date","format":"strict_date_optional_time||epoch_second"},
    "last_seen":{"type":"date","format":"strict_date_optional_time||epoch_second"}
  }}
}'
curl -k -u admin -X PUT https://localhost:9200/scan-history -H 'Content-Type: application/json' -d '{
  "mappings":{"properties":{
    "timestamp":{"type":"date","format":"epoch_second"},
    "verdict":{"type":"keyword"},
    "flags":{"type":"integer"},
    "malicious":{"type":"boolean"},
    "source":{"type":"keyword"}
  }}
}'
```

Start the backend from backend-proxy.

```sh
.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Check [health](http://127.0.0.1:8000/health) for opensearch=true. In a second terminal at the project root, serve only the frontend directory.

```sh
python3 -m http.server 5500 --bind 127.0.0.1 --directory frontend
```

Open the [dashboard](http://127.0.0.1:5500/) or [API docs](http://127.0.0.1:8000/docs).
