from __future__ import annotations

import re
from pathlib import Path
from typing import Any


CONFIG_CHECKS = [
    ("peer_sync_section", r"^\s*peers\s+[A-Za-z0-9_.-]+\s*$"),
    ("at_least_three_peer_nodes", r"^\s*peer\s+\S+\s+\d+\.\d+\.\d+\.\d+:\d+\s*$"),
    ("cookie_persistence", r"^\s*cookie\s+\S+\s+insert\b"),
    ("cookie_stick_table", r"^\s*stick\s+on\s+cookie\s*\([^)]+\)\s+table\s+\S+"),
    ("source_stick_table", r"^\s*stick\s+on\s+src\s+table\s+\S+"),
    ("cookie_table_bounded", r"^\s*stick-table\s+type\s+string\s+len\s+\d+\s+size\s+\d+\s+expire\s+\S+"),
    ("source_table_bounded", r"^\s*stick-table\s+type\s+ipv4\s+size\s+\d+\s+expire\s+\S+"),
    ("tables_use_peer_sync", r"stick-table[^\n]*\bpeers\s+\S+"),
    ("active_health_check", r"^\s*option\s+httpchk\b"),
    ("fast_health_detection", r"check\s+inter\s+(\d+)s?\s+fall\s+([2-9]|\d{2,})"),
    ("stable_server_ids", r"^\s*server\s+\S+\s+\S+[^\n]*\bid\s+\d+"),
    ("bounded_maxconn", r"^\s*maxconn\s+\d+"),
    ("admin_socket", r"^\s*stats\s+socket\s+\S+"),
]


def audit_haproxy_config(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    checks: list[dict[str, Any]] = []
    for name, pattern in CONFIG_CHECKS:
        matches = [line for line in lines if re.search(pattern, line, re.IGNORECASE)]
        if name == "at_least_three_peer_nodes":
            passed = len(matches) >= 3
            detail = f"{len(matches)} peer endpoints"
        elif name == "fast_health_detection":
            passed = any(
                (lambda m: int(m.group(1)) <= 1 and int(m.group(2)) >= 2)(
                    re.search(pattern, line, re.IGNORECASE)
                )
                for line in lines
                if re.search(pattern, line, re.IGNORECASE)
            )
            detail = "inter<=1s and fall>=2"
        else:
            passed = bool(matches)
            detail = matches[0].strip() if matches else "missing required directive"
        checks.append({"name": name, "passed": passed, "detail": detail})

    table_sizes = [
        int(match.group(1))
        for line in lines
        if (match := re.search(r"stick-table[^\n]*\bsize\s+(\d+)", line, re.IGNORECASE))
    ]
    checks.append(
        {
            "name": "explicit_table_entry_limits",
            "passed": len(table_sizes) >= 2 and all(size > 0 for size in table_sizes),
            "detail": f"table sizes={table_sizes}",
        }
    )
    return {
        "status": "PASS" if all(check["passed"] for check in checks) else "FAIL",
        "passed_count": sum(check["passed"] for check in checks),
        "total_count": len(checks),
        "checks": checks,
    }


def audit_config_file(path: str | Path) -> dict[str, Any]:
    return audit_haproxy_config(Path(path).read_text(encoding="utf-8"))
