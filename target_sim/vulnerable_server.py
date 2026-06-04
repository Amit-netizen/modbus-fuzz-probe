"""
vulnerable_server.py
--------------------
A deliberately weak Modbus TCP server that exhibits realistic vulnerabilities:

1.  Oversized-quantity crash  – quantity > 125 → unhandled exception / process exit
2.  Invalid FC crash          – FC 0xFF with >512 B payload → crash
3.  Buffer-size issue         – oversized data field logs a warning but keeps running
                                (realistic: partial crash, service degrades)

Run it with:
    python target_sim/vulnerable_server.py [--port 502] [--crash-mode soft|hard]

    soft  (default) – service keeps running but logs errors (anomaly detection test)
    hard            – service exits on specific payloads     (crash detection test)
"""

import argparse
import logging
import socket
import struct
import sys
import threading
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SERVER] %(levelname)s %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("VulnServer")

# ─────────────────────────────────────────────────────────────────────────────
MODBUS_EXCEPTION_FC_OFFSET = 0x80
EX_ILLEGAL_FUNCTION        = 0x01
EX_ILLEGAL_DATA_ADDRESS    = 0x02
EX_ILLEGAL_DATA_VALUE      = 0x03

MAX_READ_QUANTITY          = 125


def build_exception(unit_id: int, fc: int, code: int) -> bytes:
    exc_fc = (fc & 0x7F) | MODBUS_EXCEPTION_FC_OFFSET
    pdu    = struct.pack("BB", exc_fc, code)
    header = struct.pack(">HHHB", 0, 0, 1 + len(pdu), unit_id)
    return header + pdu


def handle_client(conn: socket.socket, addr, crash_mode: str) -> None:
    logger.info("Connection from %s:%d", *addr)
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break

            logger.info("RX %d bytes: %s", len(data), data.hex())

            # Minimum Modbus TCP header = 8 bytes
            if len(data) < 8:
                logger.warning("Undersized frame (%d bytes) – dropping", len(data))
                conn.sendall(build_exception(1, 0x03, EX_ILLEGAL_DATA_VALUE))
                continue

            tid, proto_id, length, unit_id = struct.unpack_from(">HHHB", data, 0)
            fc   = data[7] if len(data) > 7 else 0xFF
            payload = data[8:]

            # ── VULNERABILITY 1: non-zero protocol ID not validated ──────────
            # A strict server should reject proto_id != 0; we silently ignore it.

            # ── VULNERABILITY 2: invalid function code with large payload ─────
            if fc not in range(0x01, 0x18):
                if len(payload) > 512 and crash_mode == "hard":
                    logger.error(
                        "CRASH TRIGGER: unknown FC=0x%02X with %d-byte payload",
                        fc, len(payload),
                    )
                    conn.sendall(build_exception(unit_id, fc, EX_ILLEGAL_FUNCTION))
                    conn.close()
                    logger.critical("Simulating service crash — exiting handler thread")
                    return          # thread dies; main loop keeps accepting
                else:
                    logger.warning("Unknown FC=0x%02X", fc)
                    conn.sendall(build_exception(unit_id, fc, EX_ILLEGAL_FUNCTION))
                    continue

            # ── FC 0x03: Read Holding Registers ──────────────────────────────
            if fc == 0x03:
                if len(payload) < 4:
                    conn.sendall(build_exception(unit_id, fc, EX_ILLEGAL_DATA_VALUE))
                    continue

                start_addr, quantity = struct.unpack_from(">HH", payload, 0)

                # ── VULNERABILITY 3: no upper-bound check on quantity ─────────
                if quantity > MAX_READ_QUANTITY:
                    if crash_mode == "hard":
                        logger.error(
                            "CRASH TRIGGER: oversized quantity=%d (max=%d)",
                            quantity, MAX_READ_QUANTITY,
                        )
                        # Attempt to allocate way too much — simulate crash
                        try:
                            _ = bytearray(quantity * 2 * 1000)   # intentional OOM-ish
                        except MemoryError:
                            logger.critical("MemoryError – service crash simulated")
                            conn.close()
                            return
                        conn.sendall(build_exception(unit_id, fc, EX_ILLEGAL_DATA_VALUE))
                        conn.close()
                        return
                    else:
                        logger.warning(
                            "Oversized quantity=%d — clamping to %d", quantity, MAX_READ_QUANTITY
                        )
                        quantity = MAX_READ_QUANTITY

                # Build a valid response: byte_count + quantity register values (0x0000)
                register_data = b'\x00\x00' * quantity
                byte_count    = len(register_data)
                pdu           = struct.pack(">BBB", fc, byte_count, 0) + register_data[1:]
                # Simpler: echo back registers as zeros
                resp_data  = struct.pack("B", byte_count) + b'\x00\x00' * quantity
                resp_pdu   = bytes([fc]) + resp_data
                resp_len   = 1 + len(resp_pdu)
                resp_header = struct.pack(">HHHB", tid, 0, resp_len, unit_id)
                conn.sendall(resp_header + resp_pdu)
                logger.info(
                    "Responded: FC=0x03 start=%d qty=%d", start_addr, quantity
                )
                continue

            # ── Generic valid-FC handler ──────────────────────────────────────
            # For other supported FCs just echo an empty success response
            resp_pdu    = bytes([fc, 0x00])
            resp_header = struct.pack(">HHHB", tid, 0, 1 + len(resp_pdu), unit_id)
            conn.sendall(resp_header + resp_pdu)

    except ConnectionResetError:
        logger.info("Client %s:%d reset connection", *addr)
    except Exception as exc:
        logger.exception("Unhandled error in client handler: %s", exc)
    finally:
        conn.close()
        logger.info("Connection closed: %s:%d", *addr)


def serve(host: str, port: int, crash_mode: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(5)
        logger.info(
            "Vulnerable Modbus TCP server listening on %s:%d  [crash_mode=%s]",
            host, port, crash_mode,
        )
        while True:
            try:
                conn, addr = srv.accept()
                t = threading.Thread(
                    target=handle_client, args=(conn, addr, crash_mode), daemon=True
                )
                t.start()
            except KeyboardInterrupt:
                logger.info("Server shutting down")
                break


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vulnerable Modbus TCP simulator")
    parser.add_argument("--host",       default="127.0.0.1")
    parser.add_argument("--port",       type=int, default=5020,
                        help="Use 5020 to avoid requiring admin rights on Windows")
    parser.add_argument("--crash-mode", choices=["soft", "hard"], default="soft",
                        help="soft=log errors, hard=simulate crash/exit")
    args = parser.parse_args()
    serve(args.host, args.port, args.crash_mode)
