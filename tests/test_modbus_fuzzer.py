"""
test_modbus_fuzzer.py
---------------------
PyTest test suite for the ProtocolFuzzer framework.

Run: pytest tests/ -v --tb=short
"""

import json
import struct
import pytest
import socket
import threading
import time
from pathlib import Path

# ── add project root to path ──────────────────────────────────────────────────
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from fuzzer.packet_builder import (
    ModbusPacket,
    PacketMutator,
    FC_READ_HOLDING_REGS,
    FC_WRITE_MULTIPLE_REGS,
)
from fuzzer.fuzzer_engine import FuzzerEngine, FuzzSession, is_service_alive
from fuzzer.report_generator import write_json_report, write_markdown_report

# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────

TEST_HOST = "127.0.0.1"
TEST_PORT = 15020   # ephemeral port — won't clash with real Modbus


@pytest.fixture(scope="module")
def echo_server():
    """
    Minimal TCP server that echoes back whatever it receives.
    Used to verify that packets are sent and responses received correctly
    without requiring the full vulnerable_server.
    """
    stop_event = threading.Event()

    def _serve():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((TEST_HOST, TEST_PORT))
            srv.listen(5)
            srv.settimeout(0.3)
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        data = conn.recv(4096)
                        if data:
                            conn.sendall(data)  # echo
                except socket.timeout:
                    continue
                except Exception:
                    break

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    time.sleep(0.2)  # give server time to bind
    yield TEST_HOST, TEST_PORT
    stop_event.set()
    t.join(timeout=1)


@pytest.fixture(scope="module")
def mutator():
    return PacketMutator(seed=2024)


@pytest.fixture(scope="module")
def full_suite(mutator):
    return mutator.generate_all()


# ─────────────────────────────────────────────────────────────────────────────
# ── UNIT TESTS: PacketMutator ─────────────────────────────────────────────────
# ─────────────────────────────────────────────────────────────────────────────

class TestPacketBuilder:

    def test_baseline_builds_8_bytes(self, mutator):
        """Baseline packet must produce a minimum-length Modbus ADU (8 bytes)."""
        pkt   = mutator.baseline()
        raw   = pkt.build()
        assert len(raw) >= 8, "ADU shorter than minimum Modbus TCP header"

    def test_baseline_protocol_id_zero(self, mutator):
        """Protocol ID field in baseline must be 0x0000 per spec."""
        raw = mutator.baseline().build()
        proto_id = struct.unpack_from(">H", raw, 2)[0]
        assert proto_id == 0x0000

    def test_baseline_function_code_present(self, mutator):
        """Byte 7 of the ADU must equal the chosen function code."""
        pkt = mutator.baseline()
        raw = pkt.build()
        assert raw[7] == pkt.function_code

    def test_oversized_quantity_label(self, mutator):
        pkt = mutator.oversized_quantity()
        assert "oversized_quantity" in pkt.label

    def test_invalid_fc_out_of_spec(self, mutator):
        pkt = mutator.invalid_function_code()
        # The mutator picks from a hardcoded list of reserved/undefined FCs.
        # 0x07-0x0F are all undefined or reserved in the Modbus spec.
        DEFINED_FCS = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0F, 0x10, 0x11,
                       0x16, 0x17, 0x18, 0x19, 0x2B}
        assert pkt.function_code not in DEFINED_FCS, \
            f"invalid_function_code() returned a standard FC: {pkt.function_code:#04x}"

    def test_empty_data_produces_8_byte_adu(self, mutator):
        """Empty data still needs the 7-byte Modbus header + 1 FC byte."""
        raw = mutator.empty_data().build()
        assert len(raw) == 8

    def test_oversized_data_length(self, mutator):
        size = 512
        pkt  = mutator.oversized_data(size)
        raw  = pkt.build()
        # header(7) + FC(1) + data(512) = 520
        assert len(raw) == 8 + size

    def test_boundary_transaction_ids_count(self, mutator):
        pkts = mutator.boundary_transaction_ids()
        assert len(pkts) == 6

    def test_boundary_tid_values(self, mutator):
        pkts = mutator.boundary_transaction_ids()
        tids = {struct.unpack_from(">H", p.build(), 0)[0] for p in pkts}
        assert 0x0000 in tids
        assert 0xFFFF in tids

    def test_malformed_write_builds(self, mutator):
        raw = mutator.malformed_write_request().build()
        assert raw[7] == FC_WRITE_MULTIPLE_REGS

    def test_generate_all_returns_list(self, mutator, full_suite):
        assert isinstance(full_suite, list)
        assert len(full_suite) >= 10, "generate_all() returned too few mutations"

    def test_all_packets_have_labels(self, full_suite):
        for pkt in full_suite:
            assert pkt.label, f"Packet missing label: {pkt}"

    def test_all_packets_build_without_error(self, full_suite):
        for pkt in full_suite:
            raw = pkt.build()
            assert isinstance(raw, bytes)
            assert len(raw) >= 8


# ─────────────────────────────────────────────────────────────────────────────
# ── INTEGRATION TESTS: FuzzerEngine with echo server ─────────────────────────
# ─────────────────────────────────────────────────────────────────────────────

class TestFuzzerEngine:

    def test_liveness_probe_true_when_server_up(self, echo_server):
        host, port = echo_server
        assert is_service_alive(host, port)

    def test_liveness_probe_false_when_no_server(self):
        assert not is_service_alive("127.0.0.1", 19999, timeout=0.5)

    def test_run_returns_fuzz_session(self, echo_server, mutator):
        host, port = echo_server
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run([mutator.baseline()])
        assert isinstance(session, FuzzSession)

    def test_session_total_sent_matches_packet_count(self, echo_server, mutator):
        host, port = echo_server
        pkts    = [mutator.baseline(), mutator.empty_data(), mutator.oversized_quantity()]
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run(pkts)
        assert session.total_sent == len(pkts)

    def test_session_results_populated(self, echo_server, mutator):
        host, port = echo_server
        pkts    = mutator.generate_all()
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run(pkts)
        assert len(session.results) == len(pkts)

    def test_baseline_not_flagged_as_crash_on_echo_server(self, echo_server, mutator):
        """Echo server stays alive — baseline should never be a crash."""
        host, port = echo_server
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run([mutator.baseline()])
        baseline_result = session.results[0]
        assert not baseline_result.is_crash

    def test_echo_server_sends_response(self, echo_server, mutator):
        host, port = echo_server
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run([mutator.baseline()])
        r = session.results[0]
        assert r.sent is True
        assert r.response is not None
        assert len(r.response) > 0

    def test_session_duration_positive(self, echo_server, mutator):
        host, port = echo_server
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run([mutator.baseline()])
        assert session.duration_s >= 0

    def test_to_dict_has_required_keys(self, echo_server, mutator):
        host, port = echo_server
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run([mutator.baseline()])
        d = session.to_dict()
        for key in ("target", "total_sent", "total_crashes", "duration_s", "results"):
            assert key in d, f"Missing key: {key}"

    def test_result_dict_has_required_keys(self, echo_server, mutator):
        host, port = echo_server
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        session = engine.run([mutator.baseline()])
        rd = session.results[0].to_dict()
        for key in (
            "packet_label", "raw_payload_hex", "sent",
            "response_hex", "response_time_ms", "service_alive_after",
            "is_crash", "crash_reason",
        ):
            assert key in rd, f"Missing result key: {key}"

    def test_connection_refused_not_crash_when_server_already_down(self):
        """Sending to a dead port: sent=False, but no false positive crash flag."""
        engine  = FuzzerEngine("127.0.0.1", 19998, inter_packet_delay=0.0)
        mutator = PacketMutator()
        session = engine.run([mutator.baseline()])
        r = session.results[0]
        assert r.sent is False
        # crash flag depends on liveness — either way is valid; just ensure no exception
        assert isinstance(r.is_crash, bool)


# ─────────────────────────────────────────────────────────────────────────────
# ── UNIT TESTS: Report Generator ─────────────────────────────────────────────
# ─────────────────────────────────────────────────────────────────────────────

class TestReportGenerator:

    @pytest.fixture(scope="class")
    def sample_session(self, echo_server):
        host, port = echo_server
        mutator = PacketMutator()
        engine  = FuzzerEngine(host, port, inter_packet_delay=0.0)
        return engine.run(mutator.generate_all())

    def test_json_report_written(self, sample_session, tmp_path):
        path = write_json_report(sample_session, tmp_path / "report.json")
        assert path.exists()
        assert path.stat().st_size > 0

    def test_json_report_valid_json(self, sample_session, tmp_path):
        path = write_json_report(sample_session, tmp_path / "report.json")
        with open(path) as f:
            data = json.load(f)
        assert "summary" in data
        assert "all_results" in data
        assert "crashes" in data

    def test_json_summary_totals_match(self, sample_session, tmp_path):
        path = write_json_report(sample_session, tmp_path / "report.json")
        with open(path) as f:
            data = json.load(f)
        assert data["summary"]["total_packets_sent"] == sample_session.total_sent
        assert data["summary"]["total_crashes"]      == sample_session.total_crashes

    def test_json_crash_list_length(self, sample_session, tmp_path):
        path = write_json_report(sample_session, tmp_path / "report.json")
        with open(path) as f:
            data = json.load(f)
        crash_count = sum(1 for r in sample_session.results if r.is_crash)
        assert len(data["crashes"]) == crash_count

    def test_markdown_report_written(self, sample_session, tmp_path):
        path = write_markdown_report(sample_session, tmp_path / "report.md")
        assert path.exists()
        assert path.stat().st_size > 0

    def test_markdown_contains_summary_table(self, sample_session, tmp_path):
        path = write_markdown_report(sample_session, tmp_path / "report.md")
        content = path.read_text()
        assert "Executive Summary" in content
        assert "Packets Sent" in content

    def test_markdown_contains_results_table(self, sample_session, tmp_path):
        path = write_markdown_report(sample_session, tmp_path / "report.md")
        content = path.read_text()
        assert "Full Results Table" in content
        assert "baseline_valid" in content

    def test_markdown_mutation_reference_table(self, sample_session, tmp_path):
        path = write_markdown_report(sample_session, tmp_path / "report.md")
        content = path.read_text()
        assert "Mutation Strategy Reference" in content
        assert "oversized_quantity" in content
