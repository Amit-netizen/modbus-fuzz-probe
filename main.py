"""
main.py
-------
CLI entry point for ProtocolFuzzer.

Usage examples
--------------
# Fuzz the bundled vulnerable server (start it first in another terminal):
    python target_sim/vulnerable_server.py --port 5020 --crash-mode hard
    python main.py --host 127.0.0.1 --port 5020

# Fuzz any TCP service:
    python main.py --host 192.168.1.10 --port 502 --delay 0.2
"""

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from fuzzer.packet_builder import PacketMutator
from fuzzer.fuzzer_engine import FuzzerEngine, is_service_alive
from fuzzer.report_generator import generate_reports

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description="ProtocolFuzzer — Industrial Protocol Security Testing Framework"
    )
    parser.add_argument("--host",  default="127.0.0.1", help="Target IP/hostname")
    parser.add_argument("--port",  type=int, default=5020, help="Target TCP port")
    parser.add_argument("--delay", type=float, default=0.05,
                        help="Inter-packet delay in seconds (default: 0.05)")
    parser.add_argument("--seed",  type=int, default=42, help="RNG seed for mutations")
    parser.add_argument("--no-report", action="store_true",
                        help="Skip writing JSON/Markdown reports")
    args = parser.parse_args()

    print("""
╔══════════════════════════════════════════════════════╗
║        ProtocolFuzzer v1.0  — Modbus TCP             ║
║   Industrial Protocol Security Testing Framework     ║
╚══════════════════════════════════════════════════════╝
""")

    # Pre-flight liveness check
    logger.info("Checking target liveness: %s:%d", args.host, args.port)
    if not is_service_alive(args.host, args.port):
        logger.error(
            "Target %s:%d is not reachable. "
            "Start the simulator first:\n"
            "  python target_sim/vulnerable_server.py --port %d",
            args.host, args.port, args.port,
        )
        sys.exit(1)

    logger.info("Target is alive. Building mutation suite (seed=%d)...", args.seed)

    mutator = PacketMutator(seed=args.seed)
    packets = mutator.generate_all()
    logger.info("Generated %d mutation packets", len(packets))

    engine  = FuzzerEngine(args.host, args.port, inter_packet_delay=args.delay)
    session = engine.run(packets)

    print(f"""
┌─────────────────────────────────────────────┐
│  SESSION COMPLETE
│  Packets sent : {session.total_sent}
│  Crashes      : {session.total_crashes}
│  Crash rate   : {100*session.total_crashes/max(session.total_sent,1):.1f}%
│  Duration     : {session.duration_s:.1f}s
└─────────────────────────────────────────────┘""")

    if session.total_crashes:
        print("\n⚠️  Crash-inducing payloads:")
        for r in session.results:
            if r.is_crash:
                print(f"   • {r.packet_label}")
                print(f"     Reason : {r.crash_reason}")
                print(f"     Payload: {r.raw_payload.hex()}")

    if not args.no_report:
        json_path, md_path = generate_reports(session)
        print(f"\n📄 Reports written:")
        print(f"   JSON     → {json_path}")
        print(f"   Markdown → {md_path}")


if __name__ == "__main__":
    main()
