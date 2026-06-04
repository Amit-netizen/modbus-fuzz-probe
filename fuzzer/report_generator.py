"""
report_generator.py
-------------------
Converts a FuzzSession into structured JSON and human-readable Markdown reports.
Both formats are written to the reports/ directory.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from fuzzer.fuzzer_engine import FuzzSession, FuzzResult

REPORTS_DIR = Path(__file__).parent.parent / "reports"
REPORTS_DIR.mkdir(exist_ok=True)


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def write_json_report(session: FuzzSession, path: Optional[Path] = None) -> Path:
    if path is None:
        path = REPORTS_DIR / f"fuzz_report_{_timestamp()}.json"

    payload = {
        "report_meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool":         "ProtocolFuzzer v1.0",
            "target":       f"{session.target_host}:{session.target_port}",
        },
        "summary": {
            "total_packets_sent": session.total_sent,
            "total_crashes":      session.total_crashes,
            "crash_rate_pct":     round(
                100 * session.total_crashes / max(session.total_sent, 1), 2
            ),
            "duration_s":         session.duration_s,
        },
        "crashes": [r.to_dict() for r in session.results if r.is_crash],
        "all_results": [r.to_dict() for r in session.results],
    }

    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    return path


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def write_markdown_report(session: FuzzSession, path: Optional[Path] = None) -> Path:
    if path is None:
        path = REPORTS_DIR / f"fuzz_report_{_timestamp()}.md"

    crash_results = [r for r in session.results if r.is_crash]
    crash_rate    = 100 * session.total_crashes / max(session.total_sent, 1)

    lines = [
        "# Protocol Fuzz Testing Report",
        "",
        f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Target:** `{session.target_host}:{session.target_port}`  ",
        f"**Tool:** ProtocolFuzzer v1.0  ",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Packets Sent | {session.total_sent} |",
        f"| Crashes / Anomalies Detected | {session.total_crashes} |",
        f"| Crash Rate | {crash_rate:.1f}% |",
        f"| Session Duration | {session.duration_s:.1f}s |",
        "",
        "---",
        "",
        "## Crash / Anomaly Details",
        "",
    ]

    if not crash_results:
        lines.append("_No crashes detected. Target handled all mutations gracefully._")
    else:
        for i, r in enumerate(crash_results, 1):
            lines += [
                f"### Crash #{i}: `{r.packet_label}`",
                "",
                f"**Reason:** {r.crash_reason}  ",
                f"**Payload (hex):** `{r.raw_payload.hex()}`  ",
                f"**Payload length:** {len(r.raw_payload)} bytes  ",
                f"**Send succeeded:** {r.sent}  ",
                f"**Service alive after:** {r.service_alive_after}  ",
                "",
            ]

    lines += [
        "---",
        "",
        "## Full Results Table",
        "",
        "| # | Label | Sent | Response (B) | Time (ms) | Alive After | Crash |",
        "|---|-------|------|-------------|-----------|-------------|-------|",
    ]

    for i, r in enumerate(session.results, 1):
        resp_len = len(r.response) if r.response else 0
        crash_flag = "⚠️ YES" if r.is_crash else "✅ NO"
        lines.append(
            f"| {i} | `{r.packet_label}` | {r.sent} | {resp_len} "
            f"| {r.response_time_ms:.1f} | {r.service_alive_after} | {crash_flag} |"
        )

    lines += [
        "",
        "---",
        "",
        "## Mutation Strategy Reference",
        "",
        "| Strategy | Target Weakness |",
        "|----------|----------------|",
        "| `baseline_valid` | Reference — should always succeed |",
        "| `oversized_quantity_*` | Register count validation (spec max = 125) |",
        "| `invalid_fc_*` | Undefined function code handling |",
        "| `random_payload_*` | General input validation / parser robustness |",
        "| `empty_data` | Minimum-length boundary |",
        "| `oversized_data_*` | Buffer overflow / heap exhaustion |",
        "| `malformed_write_byte_count` | Length-field consistency check |",
        "| `bad_protocol_id_*` | Protocol field validation |",
        "| `boundary_tid_*` | 16-bit integer boundary (0x0000, 0xFFFF, etc.) |",
        "",
        "---",
        "_Generated by ProtocolFuzzer — Industrial Protocol Security Testing Framework_",
    ]

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return path


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def generate_reports(session: FuzzSession) -> tuple[Path, Path]:
    """Write both JSON and Markdown reports. Returns (json_path, md_path)."""
    ts   = _timestamp()
    json_path = REPORTS_DIR / f"fuzz_report_{ts}.json"
    md_path   = REPORTS_DIR / f"fuzz_report_{ts}.md"
    write_json_report(session, json_path)
    write_markdown_report(session, md_path)
    return json_path, md_path



