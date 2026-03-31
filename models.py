"""Pydantic models for all NetRecon Pro scan results."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanType(str, Enum):
    FULL = "full"
    PASSIVE = "passive"
    PORTS = "ports"
    DNS = "dns"
    WHOIS = "whois"


class OutputFormat(str, Enum):
    JSON = "json"
    TABLE = "table"
    MARKDOWN = "markdown"
    HTML = "html"


# --- DNS ---

class DNSRecord(BaseModel):
    record_type: str
    name: str
    value: str
    ttl: Optional[int] = None


class DNSResults(BaseModel):
    records: list[DNSRecord] = Field(default_factory=list)
    zone_transfer_possible: bool = False
    zone_transfer_data: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)


# --- Reverse DNS ---

class ReverseDNSResult(BaseModel):
    ip: str
    hostnames: list[str] = Field(default_factory=list)


# --- WHOIS ---

class WhoisResult(BaseModel):
    domain: str = ""
    registrar: str = ""
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    nameservers: list[str] = Field(default_factory=list)
    status: list[str] = Field(default_factory=list)
    registrant_name: str = ""
    registrant_org: str = ""
    registrant_country: str = ""
    emails: list[str] = Field(default_factory=list)
    dnssec: str = ""
    raw: str = ""


# --- Port Scanning ---

class PortResult(BaseModel):
    port: int
    state: str = "open"
    protocol: str = "tcp"
    service: str = ""
    banner: str = ""
    version: str = ""


class PortScanResults(BaseModel):
    open_ports: list[PortResult] = Field(default_factory=list)
    closed_count: int = 0
    filtered_count: int = 0
    scan_duration_seconds: float = 0.0


# --- SSL/TLS ---

class SSLResult(BaseModel):
    subject: dict[str, str] = Field(default_factory=dict)
    issuer: dict[str, str] = Field(default_factory=dict)
    version: int = 0
    serial_number: str = ""
    not_before: str = ""
    not_after: str = ""
    signature_algorithm: str = ""
    san: list[str] = Field(default_factory=list)
    fingerprint_sha256: str = ""
    is_expired: bool = False
    days_until_expiry: int = 0


# --- HTTP ---

class HTTPHeaderResult(BaseModel):
    status_code: int = 0
    headers: dict[str, str] = Field(default_factory=dict)
    server: str = ""
    technologies: list[str] = Field(default_factory=list)
    security_headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[dict[str, str]] = Field(default_factory=list)
    redirect_chain: list[str] = Field(default_factory=list)


# --- Subdomain Discovery ---

class SubdomainResult(BaseModel):
    subdomain: str
    ip: str = ""
    source: str = ""  # brute, crtsh, etc.


class SubdomainResults(BaseModel):
    subdomains: list[SubdomainResult] = Field(default_factory=list)
    total_checked: int = 0


# --- GeoIP ---

class GeoIPResult(BaseModel):
    ip: str = ""
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    timezone: str = ""
    isp: str = ""
    org: str = ""
    as_number: str = ""
    as_name: str = ""


# --- Traceroute ---

class TracerouteHop(BaseModel):
    hop: int
    ip: str = ""
    hostname: str = ""
    rtt_ms: float = 0.0


class TracerouteResult(BaseModel):
    hops: list[TracerouteHop] = Field(default_factory=list)
    target_reached: bool = False


# --- OS Fingerprint ---

class OSFingerprintResult(BaseModel):
    ttl_observed: int = 0
    os_guess: str = ""
    confidence: str = ""


# --- Top-level scan result ---

class ReconResult(BaseModel):
    recon_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    target: str = ""
    resolved_ip: str = ""
    scan_type: ScanType = ScanType.FULL
    status: ScanStatus = ScanStatus.PENDING
    started_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    completed_at: Optional[str] = None
    duration_seconds: float = 0.0
    dns: Optional[DNSResults] = None
    reverse_dns: Optional[ReverseDNSResult] = None
    whois: Optional[WhoisResult] = None
    ports: Optional[PortScanResults] = None
    ssl: Optional[SSLResult] = None
    http: Optional[HTTPHeaderResult] = None
    subdomains: Optional[SubdomainResults] = None
    geoip: Optional[GeoIPResult] = None
    traceroute: Optional[TracerouteResult] = None
    os_fingerprint: Optional[OSFingerprintResult] = None
    errors: list[str] = Field(default_factory=list)


# --- API request/response ---

class ReconRequest(BaseModel):
    target: str
    scan_type: ScanType = ScanType.FULL
    ports: Optional[str] = None  # e.g. "1-1024" or "80,443,8080"
    timeout: int = 30
    threads: int = 100
    output_format: OutputFormat = OutputFormat.JSON


class ReconResponse(BaseModel):
    recon_id: str
    status: ScanStatus
    message: str = ""


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "1.0.0"
    uptime_seconds: float = 0.0
