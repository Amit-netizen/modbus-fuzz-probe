"""
fuzzer_engine.py
----------------
Sends mutated packets to a target TCP service, monitors liveness after each
send, and records crash events with the exact payload that triggered them.

Transport: raw TCP sockets (no Scapy dependency at runtime, so the framework
works on Windows 11 without admin privileges for basic fuzzing).
Scapy-based raw-injection mode is gated behind USE_SCAPY env var for lab use.
"""

import os
import socket
import time
import logging
import struct
from dataclasses import dataclass, field
from typing import Optional
from fuzzer.packet_builder import ModbusPacket, PacketMutator

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result data classes
# ---------------------------------------------------------------------------

@dataclass
class FuzzResult:
    packet_label: str
    raw_payload: bytes
    sent: bool = False
    response: Optional[bytes] = None
    response_time_ms: float = 0.0
    service_alive_after: bool = True
    exception: Optional[str] = None
    is_crash: bool = False
    crash_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "packet_label":         self.packet_label,
            "raw_payload_hex":      self.raw_payload.hex(),
            "raw_payload_len":      len(self.raw_payload),
            "sent":                 self.sent,
            "response_hex":         self.response.hex() if self.response else None,
            "response_len":         len(self.response) if self.response else 0,
            "response_time_ms":     round(self.response_time_ms, 3),
            "service_alive_after":  self.service_alive_after,
            "exception":            self.exception,
            "is_crash":             self.is_crash,
            "crash_reason":         self.crash_reason,
        }


@dataclass
class FuzzSession:
    target_host: str
    target_port: int
    total_sent: int = 0
    total_crashes: int = 0
    results: list[FuzzResult] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None

    @property
    def duration_s(self) -> float:
        end = self.end_time or time.time()
        return round(end - self.start_time, 3)

    def to_dict(self) -> dict:
        return {
            "target":        f"{self.target_host}:{self.target_port}",
            "total_sent":    self.total_sent,
            "total_crashes": self.total_crashes,
            "duration_s":    self.duration_s,
            "results":       [r.to_dict() for r in self.results],
        }


# ---------------------------------------------------------------------------
# Liveness probe
# ---------------------------------------------------------------------------

def is_service_alive(host: str, port: int, timeout: float = 2.0) -> bool:
    """Try a TCP handshake to check whether the service is still accepting connections."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, TimeoutError, OSError):
        return False


# ---------------------------------------------------------------------------
# Fuzzer engine
# ---------------------------------------------------------------------------

class FuzzerEngine:
    """
    Sends a list of ModbusPacket mutations to target_host:target_port.
    After each send it probes liveness and classifies the result as
    crash / anomaly / normal.
    """

    RECV_BUFFER   = 4096
    SEND_TIMEOUT  = 3.0
    RECV_TIMEOUT  = 2.0
    LIVENESS_WAIT = 0.5   # seconds to wait before liveness probe

    def __init__(
        self,
        target_host: str = "127.0.0.1",
        target_port: int = 502,
        inter_packet_delay: float = 0.1,
    ):
        self.host  = target_host
        self.port  = target_port
        self.delay = inter_packet_delay

    # -- internal -----------------------------------------------------------

    def _send_and_receive(self, payload: bytes) -> tuple[bool, Optional[bytes], float, Optional[str]]:
        """
        Opens a fresh TCP connection, sends payload, reads response.
        Returns (sent, response_bytes, elapsed_ms, error_str).
        """
        try:
            with socket.create_connection((self.host, self.port), timeout=self.SEND_TIMEOUT) as sock:
                sock.settimeout(self.RECV_TIMEOUT)
                t0 = time.perf_counter()
                sock.sendall(payload)
                try:
                    response = sock.recv(self.RECV_BUFFER)
                except socket.timeout:
                    response = None   # no reply is not always a crash
                elapsed_ms = (time.perf_counter() - t0) * 1000
                return True, response, elapsed_ms, None
        except ConnectionRefusedError as e:
            return False, None, 0.0, f"ConnectionRefused: {e}"
        except TimeoutError as e:
            return False, None, 0.0, f"Timeout: {e}"
        except OSError as e:
            return False, None, 0.0, f"OSError: {e}"

    def _classify(
        self,
        result: FuzzResult,
        alive_before: bool,
    ) -> FuzzResult:
        """
        Populate is_crash / crash_reason based on send outcome + liveness.
        """
        if not result.sent:
            if not alive_before:
                result.is_crash    = True
                result.crash_reason = "Service was already down before send"
            else:
                # Connection refused mid-session → service just crashed
                result.is_crash    = True
                result.crash_reason = f"Send failed after service was alive: {result.exception}"
        elif not result.service_alive_after:
            result.is_crash    = True
            result.crash_reason = "Service stopped responding after this packet"
        return result

    # -- public API ---------------------------------------------------------

    def run(self, packets: list[ModbusPacket]) -> FuzzSession:
        """Execute a fuzz session and return a populated FuzzSession."""
        session = FuzzSession(target_host=self.host, target_port=self.port)

        logger.info(
            "Starting fuzz session → %s:%d  (%d packets)",
            self.host, self.port, len(packets),
        )

        for pkt in packets:
            payload      = pkt.build()
            alive_before = is_service_alive(self.host, self.port)

            sent, response, elapsed_ms, err = self._send_and_receive(payload)
            session.total_sent += 1

            time.sleep(self.LIVENESS_WAIT)
            alive_after = is_service_alive(self.host, self.port)

            result = FuzzResult(
                packet_label          = pkt.label,
                raw_payload           = payload,
                sent                  = sent,
                response              = response,
                response_time_ms      = elapsed_ms,
                service_alive_after   = alive_after,
                exception             = err,
            )
            result = self._classify(result, alive_before)

            if result.is_crash:
                session.total_crashes += 1
                logger.warning(
                    "CRASH detected → label=%s  reason=%s  payload=%s",
                    result.packet_label,
                    result.crash_reason,
                    payload.hex(),
                )
            else:
                logger.debug(
                    "OK → label=%-40s  resp=%dB  %.1fms",
                    result.packet_label,
                    len(response) if response else 0,
                    elapsed_ms,
                )

            session.results.append(result)
            time.sleep(self.delay)

        session.end_time = time.time()
        logger.info(
            "Session complete. sent=%d  crashes=%d  duration=%.1fs",
            session.total_sent, session.total_crashes, session.duration_s,
        )
        return session
