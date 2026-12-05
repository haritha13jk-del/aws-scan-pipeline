"""Module 2 - Transform: attach risk scores and findings to parsed data.

IMPORTANT: scores are a transparent, rule-based heuristic (0-10) used to
prioritise triage. They are NOT CVSS scores. Known-vulnerable version rules
reference real CVE IDs so a human can verify them.
"""
from __future__ import annotations

import re
from typing import List, Tuple

from .parser import Host, Port, ScanResult

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# service name (as reported by Nmap) -> (score, reason)
SERVICE_RULES = {
    "telnet": (8.0, "Telnet transmits credentials in cleartext"),
    "ftp": (5.0, "FTP transmits credentials in cleartext"),
    "tftp": (6.0, "TFTP has no authentication"),
    "vnc": (7.0, "VNC remote desktop exposed"),
    "ms-wbt-server": (6.0, "RDP exposed to the scanned network"),
    "microsoft-ds": (6.5, "SMB exposed; check patch level and signing"),
    "netbios-ssn": (5.0, "NetBIOS session service exposed"),
    "mysql": (5.5, "Database port reachable from scanned network"),
    "postgresql": (5.5, "Database port reachable from scanned network"),
    "ms-sql-s": (5.5, "Database port reachable from scanned network"),
    "mongod": (6.0, "MongoDB reachable; verify authentication is enabled"),
    "http": (3.0, "Unencrypted web service"),
    "ssh": (2.0, "Remote administration service exposed"),
    "https": (1.0, "Encrypted web service; review certificate and headers"),
}

# regex over "<service> <version>" -> (score, reason)
KNOWN_VULNERABLE: List[Tuple[re.Pattern, float, str]] = [
    (re.compile(r"vsftpd 2\.3\.4"), 10.0,
     "CVE-2011-2523: vsftpd 2.3.4 release contains a backdoor"),
    (re.compile(r"Apache httpd 2\.4\.49\b"), 9.0,
     "CVE-2021-41773: Apache 2.4.49 path traversal / possible RCE"),
]


def level_from_score(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score >= 2:
        return "low"
    return "info"


def severity_rank(level: str) -> int:
    return SEVERITY_ORDER.index(level)


def score_port(port: Port) -> Port:
    """Score a single port in place and return it."""
    if port.state != "open":
        return port  # closed/filtered ports carry no exposure

    score = 0.5  # any open port is a tiny bit of attack surface
    findings: List[str] = []

    if port.service in SERVICE_RULES:
        s, reason = SERVICE_RULES[port.service]
        score = max(score, s)
        findings.append(reason)

    banner = f"{port.service} {port.version or ''}".strip()
    for pattern, s, reason in KNOWN_VULNERABLE:
        if pattern.search(banner):
            score = max(score, s)
            findings.append(reason)

    port.score = score
    port.severity = level_from_score(score)
    port.findings = findings
    return port


def score_host(host: Host) -> Host:
    """Score every port, then derive a host-level risk."""
    open_ports = [score_port(p) for p in host.ports if p.state == "open"]
    for p in host.ports:
        if p.state != "open":
            score_port(p)
    if open_ports:
        base = max(p.score for p in open_ports)
        breadth = min(1.0, 0.1 * (len(open_ports) - 1))  # more services -> more surface
        host.risk_score = round(min(10.0, base + breadth), 1)
    host.risk_level = level_from_score(host.risk_score)
    return host


def enrich(scan: ScanResult) -> ScanResult:
    """Enrich all hosts and sort them highest-risk first."""
    for h in scan.hosts:
        score_host(h)
        h.ports.sort(key=lambda p: (-p.score, p.port))
    scan.hosts.sort(key=lambda h: (-h.risk_score, h.ip))
    return scan
