# 🔭 NetRecon Pro

> Professional network reconnaissance toolkit — CLI + API

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**Full-spectrum network reconnaissance** in a single tool. DNS enumeration, port scanning, service detection, subdomain discovery, WHOIS, GeoIP, SSL analysis, and more.

## Features

- ✅ DNS enumeration (A, AAAA, MX, TXT, NS, SOA, CNAME)
- ✅ Port scanning with service banner grabbing
- ✅ SSL/TLS certificate extraction
- ✅ Subdomain discovery (wordlist + certificate transparency)
- ✅ WHOIS data parsing
- ✅ GeoIP & ASN lookup
- ✅ Technology fingerprinting
- ✅ OS fingerprinting via TTL analysis
- ✅ Output in JSON, table, or markdown
- ✅ Beautiful CLI with Rich terminal output
- ✅ REST API for integration

## Quick Start

```bash
pip install -r requirements.txt

# CLI
python cli.py scan example.com
python cli.py ports example.com
python cli.py dns example.com

# API
uvicorn app:app --host 0.0.0.0 --port 8000
```

## API Reference

### Full Recon
```bash
curl -X POST http://localhost:8000/v1/recon \
  -H "Content-Type: application/json" \
  -d '{"target": "example.com"}'
```

### Passive Only
```bash
curl -X POST http://localhost:8000/v1/recon/passive \
  -H "Content-Type: application/json" \
  -d '{"target": "example.com"}'
```

**Note:** Only scan targets you own or have written authorization to test.

## License

MIT — Copyright 2024 Gavin Lamb
