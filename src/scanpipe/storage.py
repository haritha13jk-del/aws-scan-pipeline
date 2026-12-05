"""Module 3 - Load: JSON persistence plus a small query layer."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from .enrich import severity_rank
from .parser import ParseError, ScanResult

SCHEMA_VERSION = 1


def to_dict(scan: ScanResult) -> Dict[str, Any]:
    data = asdict(scan)
    data["schema_version"] = SCHEMA_VERSION
    data["summary"] = {
        "hosts": len(scan.hosts),
        "open_ports": sum(1 for h in scan.hosts for p in h.ports if p.state == "open"),
        "skipped_lines": scan.skipped_lines,
    }
    return data


def write_json(scan: ScanResult, path: str | Path) -> Path:
    out = Path(path)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(to_dict(scan), indent=2), encoding="utf-8")
    except OSError as exc:
        raise ParseError(f"cannot write {out}: {exc}") from exc
    return out


def read_json(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ParseError(f"file not found: {p}") from exc
    except json.JSONDecodeError as exc:
        raise ParseError(f"{p} is not valid JSON: {exc}") from exc
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ParseError(f"unsupported schema_version in {p}")
    return data


def flatten(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One record per port, carrying its host's details (easy to filter or load into SQL)."""
    rows = []
    for h in data["hosts"]:
        for p in h["ports"]:
            rows.append({
                "ip": h["ip"], "hostname": h["hostname"], "os": h["os"],
                "port": p["port"], "protocol": p["protocol"], "state": p["state"],
                "service": p["service"], "version": p["version"],
                "score": p["score"], "severity": p["severity"], "findings": p["findings"],
            })
    return rows


def query(
    data: Dict[str, Any],
    host: Optional[str] = None,
    service: Optional[str] = None,
    port: Optional[int] = None,
    min_severity: Optional[str] = None,
    open_only: bool = True,
) -> List[Dict[str, Any]]:
    rows = flatten(data)
    if open_only:
        rows = [r for r in rows if r["state"] == "open"]
    if host:
        rows = [r for r in rows if host in (r["ip"], r["hostname"])]
    if service:
        rows = [r for r in rows if r["service"] == service]
    if port is not None:
        rows = [r for r in rows if r["port"] == port]
    if min_severity:
        floor = severity_rank(min_severity)
        rows = [r for r in rows if severity_rank(r["severity"]) >= floor]
    return sorted(rows, key=lambda r: (-r["score"], r["ip"], r["port"]))
