"""Core reconnaissance engine for NetRecon Pro."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Optional

import dns.resolver
import dns.reversename
import dns.zone
import dns.query
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from models import (
    DNSRecord,
    DNSResults,
    GeoIPResult,
    HTTPHeaderResult,
    OSFingerprintResult,
    PortResult,
    PortScanResults,
    ReconResult,
    ReverseDNSResult,
    ScanStatus,
    ScanType,
    SSLResult,
    SubdomainResult,
    SubdomainResults,
    TracerouteHop,
    TracerouteResult,
    WhoisResult,
)
from wordlists import SUBDOMAIN_PREFIXES

logger = logging.getLogger("netrecon")

# Top 1000 TCP ports (most commonly open, based on nmap frequency data)
TOP_PORTS: list[int] = [
    1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37,
    42, 43, 49, 53, 70, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106,
    110, 111, 113, 119, 125, 135, 139, 143, 144, 146, 161, 163, 179, 199, 211,
    212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311, 340, 366, 389, 406,
    407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500, 512,
    513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563, 587, 593, 616,
    617, 625, 631, 636, 646, 648, 666, 667, 668, 683, 687, 691, 700, 705, 711,
    714, 720, 722, 726, 749, 765, 777, 783, 787, 800, 801, 808, 843, 873, 880,
    888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992, 993, 995, 999,
    1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025,
    1026, 1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037,
    1038, 1039, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047, 1048, 1049,
    1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058, 1059, 1060, 1070,
    1071, 1072, 1080, 1081, 1082, 1083, 1084, 1099, 1100, 1104, 1105, 1106,
    1107, 1108, 1110, 1111, 1112, 1113, 1117, 1119, 1121, 1122, 1131, 1138,
    1141, 1145, 1147, 1148, 1149, 1151, 1152, 1154, 1163, 1164, 1165, 1166,
    1169, 1174, 1175, 1183, 1185, 1186, 1187, 1192, 1198, 1199, 1201, 1213,
    1216, 1217, 1218, 1233, 1234, 1236, 1244, 1247, 1248, 1259, 1271, 1272,
    1277, 1287, 1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334, 1352,
    1417, 1433, 1434, 1443, 1455, 1461, 1494, 1500, 1501, 1503, 1521, 1524,
    1533, 1556, 1580, 1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700,
    1717, 1718, 1719, 1720, 1721, 1723, 1755, 1761, 1782, 1783, 1801, 1805,
    1812, 1839, 1840, 1862, 1863, 1864, 1875, 1900, 1914, 1935, 1947, 1971,
    1972, 1974, 1984, 1998, 1999, 2000, 2001, 2002, 2003, 2004, 2005, 2006,
    2007, 2008, 2009, 2010, 2013, 2020, 2021, 2022, 2030, 2033, 2034, 2035,
    2038, 2040, 2041, 2042, 2043, 2045, 2046, 2047, 2048, 2049, 2065, 2068,
    2099, 2100, 2103, 2105, 2106, 2107, 2111, 2119, 2121, 2126, 2135, 2144,
    2160, 2161, 2170, 2179, 2190, 2191, 2196, 2200, 2222, 2251, 2260, 2288,
    2301, 2323, 2366, 2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500,
    2522, 2525, 2557, 2601, 2602, 2604, 2605, 2607, 2608, 2638, 2701, 2702,
    2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910, 2920,
    2967, 2968, 2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017,
    3030, 3031, 3050, 3052, 3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261,
    3268, 3269, 3283, 3300, 3301, 3306, 3322, 3323, 3324, 3325, 3333, 3351,
    3367, 3369, 3370, 3371, 3372, 3389, 3390, 3404, 3476, 3493, 3517, 3527,
    3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801,
    3809, 3814, 3826, 3827, 3828, 3851, 3869, 3871, 3878, 3880, 3889, 3905,
    3914, 3918, 3920, 3945, 3971, 3986, 3995, 3998, 4000, 4001, 4002, 4003,
    4004, 4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224, 4242, 4279, 4321,
    4343, 4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900,
    4998, 5000, 5001, 5002, 5003, 5004, 5009, 5030, 5033, 5050, 5051, 5054,
    5060, 5061, 5080, 5087, 5100, 5101, 5102, 5120, 5190, 5200, 5214, 5221,
    5222, 5225, 5226, 5269, 5280, 5298, 5357, 5405, 5414, 5431, 5432, 5440,
    5500, 5510, 5544, 5550, 5555, 5560, 5566, 5631, 5633, 5666, 5678, 5679,
    5718, 5730, 5800, 5801, 5802, 5810, 5811, 5815, 5822, 5825, 5850, 5859,
    5862, 5877, 5900, 5901, 5902, 5903, 5904, 5906, 5907, 5910, 5911, 5915,
    5922, 5925, 5950, 5952, 5959, 5960, 5961, 5962, 5963, 5987, 5988, 5989,
    5998, 5999, 6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025,
    6059, 6100, 6101, 6106, 6112, 6123, 6129, 6156, 6346, 6389, 6502, 6510,
    6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666, 6667, 6668, 6669, 6689,
    6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001,
    7002, 7004, 7007, 7019, 7025, 7070, 7100, 7103, 7106, 7200, 7201, 7402,
    7435, 7443, 7496, 7512, 7625, 7627, 7676, 7741, 7777, 7778, 7800, 7911,
    7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002, 8007, 8008, 8009, 8010,
    8011, 8021, 8022, 8031, 8042, 8045, 8080, 8081, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100, 8180, 8181, 8192, 8193,
    8194, 8200, 8222, 8254, 8290, 8291, 8292, 8300, 8333, 8383, 8400, 8402,
    8443, 8500, 8600, 8649, 8651, 8652, 8654, 8701, 8800, 8873, 8888, 8899,
    8994, 9000, 9001, 9002, 9003, 9009, 9010, 9011, 9040, 9050, 9071, 9080,
    9081, 9090, 9091, 9099, 9100, 9101, 9102, 9103, 9110, 9111, 9200, 9207,
    9220, 9290, 9415, 9418, 9443, 9485, 9500, 9502, 9503, 9535, 9575, 9593,
    9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900, 9917, 9929, 9943,
    9944, 9968, 9998, 9999, 10000, 10001, 10002, 10003, 10004, 10009, 10010,
    10012, 10024, 10025, 10082, 10180, 10215, 10243, 10566, 10616, 10617,
    10621, 10626, 10628, 10629, 10778, 11110, 11111, 11967, 12000, 12174,
    12265, 12345, 13456, 13722, 13782, 13783, 14000, 14238, 14441, 14442,
    15000, 15002, 15003, 15004, 15660, 15742, 16000, 16001, 16012, 16016,
    16018, 16080, 16113, 16992, 16993, 17877, 17988, 18040, 18101, 18988,
    19101, 19283, 19315, 19350, 19780, 19801, 19842, 20000, 20005, 20031,
    20221, 20222, 20828, 21571, 22939, 23502, 24444, 24800, 25734, 25735,
    26214, 27000, 27352, 27353, 27355, 27356, 27715, 28201, 30000, 30718,
    30951, 31038, 31337, 32768, 32769, 32770, 32771, 32772, 32773, 32774,
    32775, 32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784,
    32785, 33354, 33899, 34571, 34572, 34573, 35500, 38292, 40193, 40911,
    41511, 42510, 44176, 44442, 44443, 44501, 45100, 48080, 49152, 49153,
    49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49163, 49165,
    49167, 49175, 49176, 49400, 49999, 50000, 50001, 50002, 50003, 50006,
    50300, 50389, 50500, 50636, 50800, 51103, 51493, 52673, 52822, 52848,
    52869, 54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294,
    57797, 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623, 64680,
    65000, 65129, 65389,
]

# Well-known port -> service mapping
SERVICE_MAP: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 119: "nntp",
    135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    179: "bgp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 500: "isakmp", 512: "exec", 513: "login",
    514: "syslog", 515: "printer", 520: "rip", 521: "ripng",
    543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp",
    563: "nntps", 587: "submission", 631: "ipp", 636: "ldaps",
    873: "rsync", 902: "vmware-auth", 990: "ftps", 993: "imaps",
    995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "ms-sql",
    1434: "ms-sql-m", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2181: "zookeeper",
    2222: "ssh-alt", 2375: "docker", 2376: "docker-ssl",
    3000: "grafana", 3128: "squid", 3268: "ldap-gc", 3269: "ldap-gc-ssl",
    3306: "mysql", 3389: "rdp", 3690: "svn", 4443: "https-alt",
    4444: "metasploit", 4567: "sinatra", 5000: "upnp", 5001: "synology",
    5060: "sip", 5061: "sip-tls", 5222: "xmpp", 5269: "xmpp-server",
    5432: "postgresql", 5555: "adb", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "k8s-api",
    6666: "irc", 6667: "irc", 6881: "bittorrent", 7001: "weblogic",
    7077: "spark", 7474: "neo4j", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8082: "http-alt",
    8083: "http-alt", 8088: "http-alt", 8089: "splunkd",
    8090: "http-alt", 8091: "couchbase", 8443: "https-alt",
    8500: "consul", 8600: "consul-dns", 8834: "nessus",
    8888: "http-alt", 9000: "sonarqube", 9042: "cassandra",
    9090: "prometheus", 9092: "kafka", 9100: "jetdirect",
    9200: "elasticsearch", 9300: "elasticsearch-transport",
    9418: "git", 9443: "https-alt", 9999: "abyss",
    10000: "webmin", 11211: "memcached", 15672: "rabbitmq-mgmt",
    25565: "minecraft", 27017: "mongodb", 27018: "mongodb",
    27019: "mongodb", 28017: "mongodb-http", 50000: "sap",
}


def _resolve_target(target: str) -> str:
    """Resolve a domain to an IP, or validate an IP."""
    try:
        socket.inet_aton(target)
        return target
    except socket.error:
        pass
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return ""


# ---------------------------------------------------------------------------
# DNS Enumeration
# ---------------------------------------------------------------------------

def dns_enumerate(domain: str, timeout: float = 5.0) -> DNSResults:
    """Enumerate all DNS record types for a domain."""
    results = DNSResults()
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    record_types = [
        "A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME",
        "SRV", "CAA", "PTR", "DNSKEY", "DS", "NAPTR", "TLSA",
    ]

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                rec = DNSRecord(
                    record_type=rtype,
                    name=domain,
                    value=str(rdata),
                    ttl=answers.rrset.ttl if answers.rrset else None,
                )
                results.records.append(rec)
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            Exception,
        ):
            continue

    # Collect nameservers
    try:
        ns_answers = resolver.resolve(domain, "NS")
        results.nameservers = [str(ns) for ns in ns_answers]
    except Exception:
        pass

    # Zone transfer attempt against each NS
    for ns in results.nameservers:
        try:
            ns_ip = socket.gethostbyname(ns.rstrip("."))
            zone = dns.zone.from_xfr(
                dns.query.xfr(ns_ip, domain, timeout=timeout)
            )
            results.zone_transfer_possible = True
            for name, node in zone.nodes.items():
                results.zone_transfer_data.append(str(name))
            break
        except Exception:
            continue

    return results


# ---------------------------------------------------------------------------
# Reverse DNS
# ---------------------------------------------------------------------------

def reverse_dns_lookup(ip: str) -> ReverseDNSResult:
    """Perform reverse DNS lookup on an IP address."""
    result = ReverseDNSResult(ip=ip)
    try:
        rev_name = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(rev_name, "PTR")
        result.hostnames = [str(ans) for ans in answers]
    except Exception:
        pass
    # Fallback with socket
    if not result.hostnames:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            result.hostnames = [hostname]
        except Exception:
            pass
    return result


# ---------------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------------

def whois_lookup(target: str) -> WhoisResult:
    """Perform WHOIS lookup with parsed output."""
    result = WhoisResult(domain=target)
    try:
        import whois as python_whois
        w = python_whois.whois(target)

        result.registrar = w.registrar or ""
        result.dnssec = str(w.dnssec) if w.dnssec else ""

        # Handle dates that may be lists
        def _date_str(val) -> str:
            if val is None:
                return ""
            if isinstance(val, list):
                val = val[0]
            if isinstance(val, datetime):
                return val.isoformat()
            return str(val)

        result.creation_date = _date_str(w.creation_date)
        result.expiration_date = _date_str(w.expiration_date)
        result.updated_date = _date_str(w.updated_date)

        if w.name_servers:
            ns_list = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers]
            result.nameservers = [str(ns).lower() for ns in ns_list]

        if w.status:
            st_list = w.status if isinstance(w.status, list) else [w.status]
            result.status = [str(s) for s in st_list]

        result.registrant_name = getattr(w, "name", "") or ""
        result.registrant_org = getattr(w, "org", "") or ""
        result.registrant_country = getattr(w, "country", "") or ""

        if hasattr(w, "emails") and w.emails:
            em = w.emails if isinstance(w.emails, list) else [w.emails]
            result.emails = [str(e) for e in em]

        result.raw = str(w.text) if hasattr(w, "text") else ""

    except Exception as exc:
        logger.warning("WHOIS lookup failed for %s: %s", target, exc)
    return result


# ---------------------------------------------------------------------------
# Port Scanning
# ---------------------------------------------------------------------------

def _scan_single_port(
    ip: str, port: int, timeout: float = 2.0
) -> Optional[PortResult]:
    """TCP connect scan on a single port with banner grab."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result_code = sock.connect_ex((ip, port))
        if result_code == 0:
            banner = ""
            try:
                # Try to grab banner
                sock.sendall(b"\r\n")
                sock.settimeout(1.5)
                banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            sock.close()

            service = SERVICE_MAP.get(port, "")
            version = _parse_version_from_banner(banner)

            return PortResult(
                port=port,
                state="open",
                protocol="tcp",
                service=service,
                banner=banner[:512],
                version=version,
            )
        sock.close()
    except Exception:
        pass
    return None


def _parse_version_from_banner(banner: str) -> str:
    """Extract version info from a service banner."""
    if not banner:
        return ""
    # Common patterns: OpenSSH_8.9p1, Apache/2.4.54, nginx/1.23.1
    patterns = [
        r"(OpenSSH[_\s][\d.p]+)",
        r"(Apache/[\d.]+)",
        r"(nginx/[\d.]+)",
        r"(Microsoft-IIS/[\d.]+)",
        r"(lighttpd/[\d.]+)",
        r"(SSH-[\d.]+-[\w.]+)",
        r"([\w-]+/[\d]+\.[\d]+(?:\.[\d]+)?)",
    ]
    for pat in patterns:
        match = re.search(pat, banner, re.IGNORECASE)
        if match:
            return match.group(1)
    return ""


def port_scan(
    ip: str,
    ports: Optional[list[int]] = None,
    timeout: float = 2.0,
    max_threads: int = 100,
) -> PortScanResults:
    """Scan ports on a target IP using TCP connect scan."""
    if ports is None:
        ports = TOP_PORTS

    results = PortScanResults()
    start_time = time.time()
    open_ports: list[PortResult] = []
    closed = 0

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(_scan_single_port, ip, port, timeout): port
            for port in ports
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
            else:
                closed += 1

    results.open_ports = sorted(open_ports, key=lambda p: p.port)
    results.closed_count = closed
    results.scan_duration_seconds = round(time.time() - start_time, 2)
    return results


def parse_port_spec(spec: str) -> list[int]:
    """Parse a port specification like '80,443,8000-8100' into a list."""
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            ports.extend(range(start, min(end + 1, 65536)))
        else:
            p = int(part)
            if 0 < p < 65536:
                ports.append(p)
    return sorted(set(ports))


# ---------------------------------------------------------------------------
# SSL/TLS
# ---------------------------------------------------------------------------

def ssl_info(hostname: str, port: int = 443, timeout: float = 5.0) -> SSLResult:
    """Extract SSL/TLS certificate information."""
    result = SSLResult()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der_cert)

        # Subject
        for attr in cert.subject:
            result.subject[attr.oid._name] = attr.value

        # Issuer
        for attr in cert.issuer:
            result.issuer[attr.oid._name] = attr.value

        result.version = cert.version.value
        result.serial_number = format(cert.serial_number, "x")
        result.not_before = cert.not_valid_before_utc.isoformat()
        result.not_after = cert.not_valid_after_utc.isoformat()
        result.signature_algorithm = cert.signature_algorithm_oid._name

        # SAN
        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            result.san = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        # Fingerprint
        result.fingerprint_sha256 = cert.fingerprint(hashes.SHA256()).hex(":")

        # Expiry check
        now = datetime.now(timezone.utc)
        expiry = cert.not_valid_after_utc.replace(tzinfo=timezone.utc)
        result.is_expired = now > expiry
        result.days_until_expiry = (expiry - now).days

    except Exception as exc:
        logger.warning("SSL info extraction failed for %s:%d: %s", hostname, port, exc)
    return result


# ---------------------------------------------------------------------------
# HTTP Header Analysis
# ---------------------------------------------------------------------------

TECH_SIGNATURES: dict[str, list[str]] = {
    "WordPress": ["wp-content", "wp-includes", "wordpress"],
    "Drupal": ["drupal", "sites/default"],
    "Joomla": ["joomla", "com_content"],
    "React": ["react", "_next"],
    "Angular": ["ng-version", "angular"],
    "Vue.js": ["vue", "__vue"],
    "jQuery": ["jquery"],
    "Bootstrap": ["bootstrap"],
    "Cloudflare": ["cloudflare", "cf-ray"],
    "AWS": ["amazons3", "amz-", "x-amz"],
    "Nginx": ["nginx"],
    "Apache": ["apache"],
    "IIS": ["microsoft-iis"],
    "Express": ["express"],
    "Django": ["csrfmiddlewaretoken", "django"],
    "Laravel": ["laravel_session", "laravel"],
    "ASP.NET": ["asp.net", "x-aspnet"],
    "PHP": ["x-powered-by: php", "phpsessid"],
    "Varnish": ["varnish", "x-varnish"],
    "Fastly": ["fastly"],
    "Akamai": ["akamai"],
}

SECURITY_HEADERS: list[str] = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
]


def http_analysis(target: str, timeout: float = 10.0) -> HTTPHeaderResult:
    """Analyze HTTP headers and detect technologies."""
    result = HTTPHeaderResult()

    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        try:
            with httpx.Client(
                follow_redirects=True,
                timeout=timeout,
                verify=False,
            ) as client:
                resp = client.get(url)
                result.status_code = resp.status_code
                result.headers = dict(resp.headers)
                result.server = resp.headers.get("server", "")

                # Redirect chain
                result.redirect_chain = [
                    str(r.url) for r in resp.history
                ]
                result.redirect_chain.append(str(resp.url))

                # Security headers
                lower_headers = {k.lower(): v for k, v in resp.headers.items()}
                for sh in SECURITY_HEADERS:
                    if sh in lower_headers:
                        result.security_headers[sh] = lower_headers[sh]

                # Technology detection
                combined = (
                    resp.text[:10000].lower()
                    + " "
                    + " ".join(f"{k}: {v}" for k, v in resp.headers.items()).lower()
                )
                detected: list[str] = []
                for tech, signatures in TECH_SIGNATURES.items():
                    for sig in signatures:
                        if sig in combined:
                            detected.append(tech)
                            break
                result.technologies = detected

                # Cookies
                for cookie in resp.cookies.jar:
                    result.cookies.append({
                        "name": cookie.name,
                        "value": cookie.value[:50],
                        "domain": cookie.domain or "",
                        "path": cookie.path or "",
                        "secure": str(cookie.secure),
                        "httponly": str(
                            "httponly" in (cookie._rest.keys() if hasattr(cookie, "_rest") else [])
                        ),
                    })

                return result
        except Exception:
            continue

    return result


# ---------------------------------------------------------------------------
# Subdomain Discovery
# ---------------------------------------------------------------------------

def _check_subdomain(subdomain: str, timeout: float = 2.0) -> Optional[SubdomainResult]:
    """Check if a subdomain resolves."""
    try:
        ip = socket.gethostbyname(subdomain)
        return SubdomainResult(subdomain=subdomain, ip=ip, source="brute")
    except socket.gaierror:
        return None


def _crtsh_lookup(domain: str, timeout: float = 15.0) -> list[SubdomainResult]:
    """Query crt.sh Certificate Transparency logs."""
    results: list[SubdomainResult] = []
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        with httpx.Client(timeout=timeout, verify=False) as client:
            resp = client.get(url)
            if resp.status_code == 200:
                entries = resp.json()
                seen: set[str] = set()
                for entry in entries:
                    name_value = entry.get("name_value", "")
                    for name in name_value.split("\n"):
                        name = name.strip().lower()
                        if name and name not in seen and name.endswith(f".{domain}"):
                            seen.add(name)
                            ip = ""
                            try:
                                ip = socket.gethostbyname(name)
                            except Exception:
                                pass
                            results.append(
                                SubdomainResult(subdomain=name, ip=ip, source="crtsh")
                            )
    except Exception as exc:
        logger.warning("crt.sh lookup failed: %s", exc)
    return results


def subdomain_discovery(
    domain: str,
    wordlist: Optional[list[str]] = None,
    max_threads: int = 50,
    timeout: float = 2.0,
) -> SubdomainResults:
    """Discover subdomains via brute-force and Certificate Transparency."""
    if wordlist is None:
        wordlist = SUBDOMAIN_PREFIXES

    results = SubdomainResults(total_checked=len(wordlist))
    found: dict[str, SubdomainResult] = {}

    # Brute force
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(_check_subdomain, f"{prefix}.{domain}", timeout): prefix
            for prefix in wordlist
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                found[result.subdomain] = result

    # Certificate Transparency
    ct_results = _crtsh_lookup(domain)
    for sr in ct_results:
        if sr.subdomain not in found:
            found[sr.subdomain] = sr

    results.subdomains = sorted(found.values(), key=lambda s: s.subdomain)
    return results


# ---------------------------------------------------------------------------
# GeoIP Lookup
# ---------------------------------------------------------------------------

def geoip_lookup(ip: str, timeout: float = 5.0) -> GeoIPResult:
    """Lookup GeoIP information using ip-api.com."""
    result = GeoIPResult(ip=ip)
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"http://ip-api.com/json/{ip}?fields=66846719")
            if resp.status_code == 200:
                data = resp.json()
                result.country = data.get("country", "")
                result.country_code = data.get("countryCode", "")
                result.region = data.get("regionName", "")
                result.city = data.get("city", "")
                result.latitude = data.get("lat", 0.0)
                result.longitude = data.get("lon", 0.0)
                result.timezone = data.get("timezone", "")
                result.isp = data.get("isp", "")
                result.org = data.get("org", "")
                result.as_number = str(data.get("as", ""))
                result.as_name = data.get("asname", "")
    except Exception as exc:
        logger.warning("GeoIP lookup failed for %s: %s", ip, exc)
    return result


# ---------------------------------------------------------------------------
# Traceroute (ICMP-based, requires elevated privileges on most systems)
# ---------------------------------------------------------------------------

def traceroute(target: str, max_hops: int = 30, timeout: float = 2.0) -> TracerouteResult:
    """Perform a UDP-based traceroute."""
    result = TracerouteResult()
    dest_ip = _resolve_target(target)
    if not dest_ip:
        return result

    dest_port = 33434

    for ttl in range(1, max_hops + 1):
        try:
            recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            recv_sock.settimeout(timeout)

            send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)

            start_time = time.time()
            send_sock.sendto(b"", (dest_ip, dest_port + ttl))

            try:
                data, addr = recv_sock.recvfrom(512)
                rtt = (time.time() - start_time) * 1000
                hop_ip = addr[0]

                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(hop_ip)[0]
                except Exception:
                    pass

                hop = TracerouteHop(
                    hop=ttl,
                    ip=hop_ip,
                    hostname=hostname,
                    rtt_ms=round(rtt, 2),
                )
                result.hops.append(hop)

                if hop_ip == dest_ip:
                    result.target_reached = True
                    break

            except socket.timeout:
                result.hops.append(
                    TracerouteHop(hop=ttl, ip="*", hostname="", rtt_ms=0.0)
                )

            finally:
                send_sock.close()
                recv_sock.close()

        except PermissionError:
            logger.warning("Traceroute requires elevated privileges (raw sockets).")
            result.hops.append(
                TracerouteHop(hop=ttl, ip="*", hostname="permission_denied", rtt_ms=0.0)
            )
            break
        except Exception as exc:
            logger.warning("Traceroute hop %d failed: %s", ttl, exc)
            result.hops.append(
                TracerouteHop(hop=ttl, ip="*", hostname="error", rtt_ms=0.0)
            )

    return result


# ---------------------------------------------------------------------------
# OS Fingerprinting (TTL heuristic)
# ---------------------------------------------------------------------------

def os_fingerprint(ip: str, timeout: float = 3.0) -> OSFingerprintResult:
    """Guess OS based on TTL value from ICMP ping or TCP connect."""
    result = OSFingerprintResult()

    # Try TCP connect to common port to observe TTL
    ttl_value = None
    for port in (80, 443, 22, 445):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            # We can't easily get TTL from a regular socket, use raw ICMP instead
            sock.close()
            break
        except Exception:
            continue

    # ICMP ping to get TTL
    try:
        icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        icmp_sock.settimeout(timeout)

        # Build ICMP echo request
        icmp_type = 8  # Echo Request
        icmp_code = 0
        checksum = 0
        ident = 0x1234
        seq = 1
        header = struct.pack("!BBHHH", icmp_type, icmp_code, checksum, ident, seq)
        payload = b"NetReconPro" + b"\x00" * 21  # 32 bytes payload
        # Calculate checksum
        packet = header + payload
        csum = 0
        for i in range(0, len(packet), 2):
            if i + 1 < len(packet):
                csum += (packet[i] << 8) + packet[i + 1]
            else:
                csum += packet[i] << 8
        csum = (csum >> 16) + (csum & 0xFFFF)
        csum += csum >> 16
        checksum = ~csum & 0xFFFF
        header = struct.pack("!BBHHH", icmp_type, icmp_code, checksum, ident, seq)
        packet = header + payload

        icmp_sock.sendto(packet, (ip, 0))
        data, _ = icmp_sock.recvfrom(1024)
        icmp_sock.close()

        # Parse IP header to get TTL (byte 8)
        if len(data) >= 9:
            ttl_value = data[8]

    except PermissionError:
        logger.warning("OS fingerprint via ICMP requires elevated privileges.")
    except Exception as exc:
        logger.debug("ICMP ping failed: %s", exc)

    if ttl_value is not None:
        result.ttl_observed = ttl_value
        if ttl_value <= 64:
            result.os_guess = "Linux/Unix/macOS"
            result.confidence = "medium" if ttl_value == 64 else "low"
        elif ttl_value <= 128:
            result.os_guess = "Windows"
            result.confidence = "medium" if ttl_value == 128 else "low"
        elif ttl_value <= 255:
            result.os_guess = "Network Device (Cisco/Solaris)"
            result.confidence = "low"
    else:
        result.os_guess = "unknown"
        result.confidence = "none"

    return result


# ---------------------------------------------------------------------------
# Full Recon Orchestrator
# ---------------------------------------------------------------------------

def run_recon(
    target: str,
    scan_type: ScanType = ScanType.FULL,
    port_spec: Optional[str] = None,
    timeout: float = 30.0,
    max_threads: int = 100,
    progress_callback=None,
) -> ReconResult:
    """Run a full or partial reconnaissance scan on a target."""
    start = time.time()
    result = ReconResult(target=target, scan_type=scan_type, status=ScanStatus.RUNNING)

    # Resolve target
    resolved_ip = _resolve_target(target)
    if not resolved_ip:
        result.status = ScanStatus.FAILED
        result.errors.append(f"Could not resolve target: {target}")
        return result
    result.resolved_ip = resolved_ip

    is_domain = not _is_ip(target)

    def _step(name: str):
        if progress_callback:
            progress_callback(name)

    try:
        # DNS (always for domains)
        if is_domain and scan_type in (ScanType.FULL, ScanType.PASSIVE, ScanType.DNS):
            _step("DNS Enumeration")
            try:
                result.dns = dns_enumerate(target, timeout=min(timeout, 10))
            except Exception as exc:
                result.errors.append(f"DNS: {exc}")

        # Reverse DNS
        if scan_type in (ScanType.FULL, ScanType.PASSIVE):
            _step("Reverse DNS")
            try:
                result.reverse_dns = reverse_dns_lookup(resolved_ip)
            except Exception as exc:
                result.errors.append(f"Reverse DNS: {exc}")

        # WHOIS
        if scan_type in (ScanType.FULL, ScanType.PASSIVE, ScanType.WHOIS):
            _step("WHOIS Lookup")
            try:
                whois_target = target if is_domain else resolved_ip
                result.whois = whois_lookup(whois_target)
            except Exception as exc:
                result.errors.append(f"WHOIS: {exc}")

        # Port Scan (active only)
        if scan_type in (ScanType.FULL, ScanType.PORTS):
            _step("Port Scanning")
            try:
                ports = parse_port_spec(port_spec) if port_spec else None
                result.ports = port_scan(
                    resolved_ip,
                    ports=ports,
                    timeout=min(timeout, 3),
                    max_threads=max_threads,
                )
            except Exception as exc:
                result.errors.append(f"Port Scan: {exc}")

        # SSL/TLS
        if scan_type in (ScanType.FULL, ScanType.PASSIVE):
            _step("SSL/TLS Analysis")
            try:
                ssl_target = target if is_domain else resolved_ip
                result.ssl = ssl_info(ssl_target, timeout=min(timeout, 10))
            except Exception as exc:
                result.errors.append(f"SSL: {exc}")

        # HTTP Analysis
        if scan_type in (ScanType.FULL, ScanType.PASSIVE):
            _step("HTTP Analysis")
            try:
                http_target = target if is_domain else resolved_ip
                result.http = http_analysis(http_target, timeout=min(timeout, 15))
            except Exception as exc:
                result.errors.append(f"HTTP: {exc}")

        # Subdomain Discovery (domain only)
        if is_domain and scan_type in (ScanType.FULL, ScanType.PASSIVE):
            _step("Subdomain Discovery")
            try:
                result.subdomains = subdomain_discovery(
                    target,
                    max_threads=max_threads,
                    timeout=min(timeout, 3),
                )
            except Exception as exc:
                result.errors.append(f"Subdomains: {exc}")

        # GeoIP
        if scan_type in (ScanType.FULL, ScanType.PASSIVE):
            _step("GeoIP Lookup")
            try:
                result.geoip = geoip_lookup(resolved_ip, timeout=min(timeout, 10))
            except Exception as exc:
                result.errors.append(f"GeoIP: {exc}")

        # Traceroute (active only)
        if scan_type == ScanType.FULL:
            _step("Traceroute")
            try:
                result.traceroute = traceroute(resolved_ip, timeout=min(timeout, 3))
            except Exception as exc:
                result.errors.append(f"Traceroute: {exc}")

        # OS Fingerprint (active only)
        if scan_type == ScanType.FULL:
            _step("OS Fingerprinting")
            try:
                result.os_fingerprint = os_fingerprint(resolved_ip, timeout=min(timeout, 5))
            except Exception as exc:
                result.errors.append(f"OS Fingerprint: {exc}")

        result.status = ScanStatus.COMPLETED

    except Exception as exc:
        result.status = ScanStatus.FAILED
        result.errors.append(f"Fatal: {exc}")

    result.completed_at = datetime.utcnow().isoformat()
    result.duration_seconds = round(time.time() - start, 2)
    _step("Complete")
    return result


def _is_ip(target: str) -> bool:
    """Check if target is an IP address."""
    try:
        socket.inet_aton(target)
        return True
    except socket.error:
        return False
