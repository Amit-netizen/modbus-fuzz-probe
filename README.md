# modbus-fuzz-probe

**Mutation-based fuzzing framework for Modbus TCP — Python · PyTest · Structured JSON/Markdown Reporting**

A purpose-built security testing tool that forges malformed Modbus TCP frames at the byte level, fires them at a target service, detects crashes, and produces evidence-grade JSON + Markdown reports. Built to demonstrate protocol-layer vulnerability assessment on ICS/OT infrastructure.

```
┌──────────────────────────────────────────────────────────┐
│  PacketMutator       FuzzerEngine          ReportGen     │
│  ─────────────       ────────────          ─────────     │
│  9 strategies  ──►   raw TCP send    ──►   JSON          │
│  17 packets          liveness probe        Markdown      │
│  (Modbus ADU)        crash classify        (reports/)    │
└──────────────────────────────────────────────────────────┘
```

---

## Screenshots

### 32/32 Tests Passing

![Test suite — 32 passed](screenshots/32test-1.png)
![Test suite — final line](screenshots/32test-2.png)

### Fuzzer Running Against Vulnerable Simulator

![Fuzzer SESSION COMPLETE output](screenshots/fuzzer.png)

### Server Terminal — CRASH TRIGGER Detected

![Server log with CRASH TRIGGER line](screenshots/fuzzer-2.png)

### JSON Report in VS Code

![JSON fuzz report](screenshots/json-report.png)

### Markdown Report (raw + full results table)

![Markdown report — executive summary](screenshots/fuzz-report-1.png)
![Markdown report — full results table](screenshots/fuzz-report-2.png)

---

## Tech stack

| Layer | Technology |
|-------|-----------|
| Protocol modelling | `struct` (Modbus TCP ADU byte-level construction) |
| Transport | Raw TCP sockets (`socket` stdlib) |
| Test framework | `pytest` — 32 tests, 3 test classes |
| Reporting | `json` + custom Markdown generator |
| Target simulator | Pure-Python intentionally-vulnerable Modbus server |

---

## Project structure

```
modbus-fuzz-probe/
├── fuzzer/
│   ├── packet_builder.py    # ModbusPacket dataclass + PacketMutator (9 strategies, 17 packets)
│   ├── fuzzer_engine.py     # FuzzerEngine — TCP send, liveness probe, crash classify
│   └── report_generator.py # JSON + Markdown report writer
├── tests/
│   └── test_modbus_fuzzer.py  # 32 PyTest tests across 3 classes
├── target_sim/
│   └── vulnerable_server.py   # Intentionally buggy Modbus TCP server (soft/hard crash modes)
├── reports/                   # Auto-generated session reports
├── screenshots/               # Portfolio evidence
├── main.py                    # CLI entry point
└── requirements.txt
```

---

## Mutation strategies

| Strategy | Vulnerability targeted |
|----------|----------------------|
| `baseline_valid` | Reference — must always pass |
| `oversized_quantity_*` | Register count validation (spec max = 125) |
| `invalid_fc_*` | Undefined / reserved function code handling |
| `random_payload_*` | General input validation / parser robustness |
| `empty_data` | Minimum-length boundary condition |
| `oversized_data_*` | Buffer overflow / heap exhaustion (up to 2 KB) |
| `malformed_write_byte_count` | Length-field consistency (deliberately lying byte_count) |
| `bad_protocol_id_*` | Protocol ID field validation (must be 0x0000 per spec) |
| `boundary_tid_*` | 16-bit integer boundary: 0x0000, 0x7FFF, 0xFFFF, etc. |

---

## Quick start (Windows 11)

### 1 — Install dependencies

```powershell
cd "C:\path\to\modbus-fuzz-probe"
python -m pip install -r requirements.txt
```

### 2 — Start the vulnerable simulator (Terminal 1)

```powershell
python target_sim/vulnerable_server.py --port 5020 --crash-mode hard
```

Expected:
```
10:09:48 [SERVER] INFO  Vulnerable Modbus TCP server listening on 127.0.0.1:5020  [crash_mode=hard]
```

### 3 — Run the fuzzer (Terminal 2)

```powershell
python main.py --host 127.0.0.1 --port 5020
```

Expected output:
```
╔══════════════════════════════════════════════════════╗
║        ProtocolFuzzer v1.0  — Modbus TCP             ║
╚══════════════════════════════════════════════════════╝

SESSION COMPLETE
  Packets sent : 17
  Crashes      : 2
  Crash rate   : 11.8%
  Duration     : 10.1s

⚠️  Crash-inducing payloads:
   • invalid_fc_0x00
   • oversized_data_2048B

📄 Reports written:
   JSON     → reports/fuzz_report_20260604T044028Z.json
   Markdown → reports/fuzz_report_20260604T044028Z.md
```

### 4 — Run the test suite

```powershell
pytest tests/ -v
# → 32 passed
```

### 5 — Run with coverage (optional)

```powershell
python -m pip install pytest-cov
pytest tests/ -v --cov=fuzzer --cov-report=term-missing
```

---

## Soft mode vs Hard mode

```powershell
# Soft mode — service logs errors but stays alive (anomaly detection scenario)
python target_sim/vulnerable_server.py --port 5020 --crash-mode soft

# Hard mode — service exits on specific payloads (crash detection scenario)
python target_sim/vulnerable_server.py --port 5020 --crash-mode hard
```

Use **hard** mode for crash detection screenshots. Soft mode is useful for testing anomaly classification logic without killing the server.

---

## Sample JSON report structure

```json
{
  "report_meta": {
    "generated_at": "2026-06-04T04:40:28Z",
    "tool": "ProtocolFuzzer v1.0",
    "target": "127.0.0.1:5020"
  },
  "summary": {
    "total_packets_sent": 17,
    "total_crashes": 2,
    "crash_rate_pct": 11.76,
    "duration_s": 10.1
  },
  "crashes": [
    {
      "packet_label": "oversized_data_2048B",
      "raw_payload_hex": "00000000080210...",
      "raw_payload_len": 2056,
      "crash_reason": "Service stopped responding after this packet",
      "service_alive_after": false
    }
  ]
}
```

---

## Extending the fuzzer

Add a new mutation strategy in `fuzzer/packet_builder.py`:

```python
def unicode_overflow(self) -> ModbusPacket:
    """Inject multi-byte UTF-8 sequences into the data field."""
    payload = "ä" * 100  # 2 bytes each in UTF-8
    return ModbusPacket(
        function_code=FC_WRITE_MULTIPLE_REGS,
        data=payload.encode("utf-8"),
        label="unicode_overflow",
    )
```

Then add it to `generate_all()` and write a PyTest case for it.

---

## Why Modbus TCP

Modbus TCP is the dominant fieldbus protocol in industrial control systems — PLCs, drives, SCADA endpoints, energy meters. Fuzzing at the ADU level (forging raw `struct.pack` frames rather than using a library abstraction) requires understanding *exactly* where parsers can fail: length field mismatches, undefined function codes, integer boundary conditions. The `target_sim/vulnerable_server.py` with its deliberately broken byte-count handling demonstrates where these bugs live in real implementations.

---

*Amit Kumar — 2026*
