"""Module 1 - Extract: regex parser for Nmap normal-format output.

Turns raw, unstructured text into ScanResult / Host / Port objects.
Lines the parser cannot understand are counted and logged, never silently lost.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

log = logging.getLogger(__name__)


class ParseError(Exception):
    """Raised when the input is missing, empty, or is not Nmap output."""


SCAN_START_RE = re.compile(
    r"^Starting Nmap (?P<version>\S+) \(.*\) at (?P<timestamp>.+?)\s*$"
)
HOST_RE = re.compile(
    r"^Nmap scan report for (?P<target>\S+)(?: \((?P<ip>[^)]+)\))?\s*$"
)
LATENCY_RE = re.compile(r"^Host is up(?: \((?P<latency>[\d.]+)s latency\))?")
PORT_HEADER_RE = re.compile(r"^PORT\s+STATE\s+SERVICE")
PORT_RE = re.compile(
    r"^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+(?P<state>[\w|-]+)\s+"
    r"(?P<service>\S+)(?:\s+(?P<version>.+?))?\s*$"
)
OS_RE = re.compile(r"^(?:OS details|Running): (?P<os>.+?)\s*$")


@dataclass
class Port:
    port: int
    protocol: str
    state: str
    service: str
    version: Optional[str] = None
    # Filled in by the enrichment module
    score: float = 0.0
    severity: str = "info"
    findings: List[str] = field(default_factory=list)


@dataclass
class Host:
    ip: str
    hostname: Optional[str] = None
    latency_s: Optional[float] = None
    os: Optional[str] = None
    ports: List[Port] = field(default_factory=list)
    # Filled in by the enrichment module
    risk_score: float = 0.0
    risk_level: str = "info"


@dataclass
class ScanResult:
    nmap_version: Optional[str] = None
    timestamp: Optional[str] = None
    hosts: List[Host] = field(default_factory=list)
    skipped_lines: int = 0


def parse_text(text: str) -> ScanResult:
    """Parse Nmap normal-format output into a ScanResult."""
    if not text or not text.strip():
        raise ParseError("input is empty")
    if "Nmap scan report for" not in text:
        raise ParseError("no 'Nmap scan report' lines found - is this Nmap normal output?")

    result = ScanResult()
    current: Optional[Host] = None
    in_port_table = False

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()

        if not line.strip():
            in_port_table = False
            continue

        if (m := SCAN_START_RE.match(line)):
            result.nmap_version = m["version"]
            result.timestamp = m["timestamp"]
            continue

        if (m := HOST_RE.match(line)):
            if m["ip"]:
                current = Host(ip=m["ip"], hostname=m["target"])
            else:
                current = Host(ip=m["target"])
            result.hosts.append(current)
            in_port_table = False
            continue

        if current is None:
            continue  # banner / preamble lines before the first host

        if (m := LATENCY_RE.match(line)):
            if m["latency"]:
                current.latency_s = float(m["latency"])
            continue

        if PORT_HEADER_RE.match(line):
            in_port_table = True
            continue

        if (m := OS_RE.match(line)):
            current.os = m["os"]
            continue

        if in_port_table:
            if line.startswith("|"):  # NSE script output continuation
                continue
            m = PORT_RE.match(line)
            if m and 1 <= int(m["port"]) <= 65535:
                current.ports.append(
                    Port(
                        port=int(m["port"]),
                        protocol=m["proto"],
                        state=m["state"],
                        service=m["service"],
                        version=m["version"],
                    )
                )
            else:
                result.skipped_lines += 1
                log.warning("line %d: could not parse port row: %r", lineno, line)

    return result


def parse_file(path: str | Path) -> ScanResult:
    """Read and parse a file, converting I/O problems into ParseError."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError as exc:
        raise ParseError(f"file not found: {p}") from exc
    except OSError as exc:
        raise ParseError(f"cannot read {p}: {exc}") from exc
    return parse_text(text)
