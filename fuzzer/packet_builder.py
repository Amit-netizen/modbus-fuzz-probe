"""
packet_builder.py
-----------------
Constructs well-formed and malformed Modbus TCP packets using raw sockets + struct.
Scapy is used for raw TCP/IP injection in the fuzzer; this module handles
Modbus Application Data Unit (ADU) construction and payload mutation.
"""

import struct
import random
import string
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Modbus TCP ADU layout
#   [Transaction ID: 2B] [Protocol ID: 2B] [Length: 2B] [Unit ID: 1B]
#   [Function Code: 1B] [Data: N bytes]
# ---------------------------------------------------------------------------

MODBUS_PORT = 502

# Function codes used in read/write operations
FC_READ_COILS           = 0x01
FC_READ_DISCRETE_INPUTS = 0x02
FC_READ_HOLDING_REGS    = 0x03
FC_READ_INPUT_REGS      = 0x04
FC_WRITE_SINGLE_COIL    = 0x05
FC_WRITE_SINGLE_REG     = 0x06
FC_WRITE_MULTIPLE_REGS  = 0x10

VALID_FUNCTION_CODES = [
    FC_READ_COILS, FC_READ_DISCRETE_INPUTS,
    FC_READ_HOLDING_REGS, FC_READ_INPUT_REGS,
    FC_WRITE_SINGLE_COIL, FC_WRITE_SINGLE_REG,
    FC_WRITE_MULTIPLE_REGS,
]


@dataclass
class ModbusPacket:
    transaction_id: int = 0
    protocol_id: int = 0
    unit_id: int = 1
    function_code: int = FC_READ_HOLDING_REGS
    data: bytes = b'\x00\x00\x00\x01'   # start_addr=0, quantity=1
    label: str = "normal"               # tag for reporting

    def build(self) -> bytes:
        """Serialise to a raw Modbus TCP ADU byte string."""
        pdu = bytes([self.function_code]) + self.data
        # length field = unit_id (1B) + PDU
        length = 1 + len(pdu)
        header = struct.pack(
            ">HHHB",
            self.transaction_id,
            self.protocol_id,
            length,
            self.unit_id,
        )
        return header + pdu

    def __repr__(self) -> str:
        return (
            f"ModbusPacket(tid={self.transaction_id:#06x}, "
            f"fc={self.function_code:#04x}, "
            f"data_len={len(self.data)}, label={self.label!r})"
        )


# ---------------------------------------------------------------------------
# Mutation strategies
# ---------------------------------------------------------------------------

class PacketMutator:
    """
    Generates mutated Modbus TCP packets for fuzz testing.
    Each strategy targets a different class of input-validation weakness.
    """

    def __init__(self, seed: int = 42):
        self._rng = random.Random(seed)

    # -- helpers ------------------------------------------------------------

    def _rand_bytes(self, n: int) -> bytes:
        return bytes(self._rng.randint(0, 255) for _ in range(n))

    def _rand_printable(self, n: int) -> bytes:
        return "".join(
            self._rng.choice(string.printable) for _ in range(n)
        ).encode("latin-1")

    # -- public mutation methods --------------------------------------------

    def baseline(self) -> ModbusPacket:
        """Textbook-valid read-holding-registers request."""
        return ModbusPacket(
            transaction_id=0x0001,
            function_code=FC_READ_HOLDING_REGS,
            data=struct.pack(">HH", 0x0000, 0x0001),   # addr=0, qty=1
            label="baseline_valid",
        )

    def oversized_quantity(self) -> ModbusPacket:
        """Request far more registers than Modbus spec allows (max=125)."""
        qty = self._rng.choice([0x007E, 0x007F, 0x0080, 0xFFFF, 0x0000])
        return ModbusPacket(
            function_code=FC_READ_HOLDING_REGS,
            data=struct.pack(">HH", 0x0000, qty),
            label=f"oversized_quantity_{qty:#06x}",
        )

    def invalid_function_code(self) -> ModbusPacket:
        """Send a reserved / undefined function code."""
        bad_fc = self._rng.choice([0x00, 0x07, 0x0E, 0x28, 0x41, 0x64, 0x7F, 0xFF])
        return ModbusPacket(
            function_code=bad_fc,
            data=struct.pack(">HH", 0x0000, 0x0001),
            label=f"invalid_fc_{bad_fc:#04x}",
        )

    def random_data_payload(self, length: int = 64) -> ModbusPacket:
        """Completely random bytes after a valid function code."""
        fc = self._rng.choice(VALID_FUNCTION_CODES)
        return ModbusPacket(
            function_code=fc,
            data=self._rand_bytes(length),
            label=f"random_payload_{length}B",
        )

    def empty_data(self) -> ModbusPacket:
        """Zero-length data field — triggers length-check bugs."""
        return ModbusPacket(
            function_code=FC_READ_HOLDING_REGS,
            data=b"",
            label="empty_data",
        )

    def oversized_data(self, size: int = 1024) -> ModbusPacket:
        """Extremely large data field — potential buffer overflow."""
        return ModbusPacket(
            function_code=FC_WRITE_MULTIPLE_REGS,
            data=self._rand_bytes(size),
            label=f"oversized_data_{size}B",
        )

    def boundary_transaction_ids(self) -> list[ModbusPacket]:
        """Edge values for the 16-bit transaction ID."""
        packets = []
        for tid in [0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]:
            p = ModbusPacket(
                transaction_id=tid,
                function_code=FC_READ_HOLDING_REGS,
                data=struct.pack(">HH", 0, 1),
                label=f"boundary_tid_{tid:#06x}",
            )
            packets.append(p)
        return packets

    def malformed_write_request(self) -> ModbusPacket:
        """Write-multiple-registers with mismatched byte count."""
        # spec: data = [start_addr(2), qty(2), byte_count(1), values(qty*2)]
        # here we deliberately lie about byte_count
        start_addr = 0x0000
        qty        = 0x0003           # claims 3 registers (6 bytes)
        byte_count = 0xFF             # lies: says 255 bytes follow
        values     = struct.pack(">HH", 0x1234, 0x5678)  # only 2 regs worth
        data = struct.pack(">HHB", start_addr, qty, byte_count) + values
        return ModbusPacket(
            function_code=FC_WRITE_MULTIPLE_REGS,
            data=data,
            label="malformed_write_byte_count",
        )

    def non_zero_protocol_id(self) -> ModbusPacket:
        """Protocol ID must be 0x0000 in Modbus TCP — violate it."""
        pkt = self.baseline()
        pkt.protocol_id = self._rng.choice([0x0001, 0x00FF, 0xDEAD, 0xFFFF])
        pkt.label = f"bad_protocol_id_{pkt.protocol_id:#06x}"
        return pkt

    def generate_all(self) -> list[ModbusPacket]:
        """Return the full mutation suite."""
        suite: list[ModbusPacket] = [
            self.baseline(),
            self.oversized_quantity(),
            self.invalid_function_code(),
            self.random_data_payload(16),
            self.random_data_payload(256),
            self.random_data_payload(1024),
            self.empty_data(),
            self.oversized_data(512),
            self.oversized_data(2048),
            self.malformed_write_request(),
            self.non_zero_protocol_id(),
        ]
        suite.extend(self.boundary_transaction_ids())
        return suite
