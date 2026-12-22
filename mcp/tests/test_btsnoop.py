"""Tests for malformed btsnoop capture handling in brx_mcp.btsnoop."""

import struct
import tempfile
from pathlib import Path

from brx_mcp.btsnoop import extract_att, parse_btsnoop

_HEADER = b"btsnoop\x00" + struct.pack(">II", 1, 1002)


def _write_temp(data: bytes) -> Path:
    handle = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
    try:
        handle.write(data)
    finally:
        handle.close()
    return Path(handle.name)


def test_truncated_header_raises_value_error() -> None:
    path = _write_temp(b"btsnoop\x00\x00\x00")
    try:
        try:
            parse_btsnoop(path)
            raise AssertionError("expected ValueError for truncated header")
        except ValueError as exc:
            assert "truncated header" in str(exc)
    finally:
        path.unlink(missing_ok=True)


def test_record_shorter_than_stated_length_is_skipped() -> None:
    # Claim 20 bytes in incl_len, but only provide 5 bytes after the 24-byte record header.
    rec_header = struct.pack(">IIIIq", 20, 20, 0, 0, 1000)
    path = _write_temp(_HEADER + rec_header + b"\x02\x00\x00\x00\x00")
    try:
        packets = parse_btsnoop(path)
        assert packets == []
    finally:
        path.unlink(missing_ok=True)


def test_non_acl_records_are_skipped() -> None:
    # datalink 1002 (HCI UART): packet type 0x04 is an HCI event, not ACL (0x02)
    uart_event = {"ts_us": 100, "flags": 0, "data": b"\x04\x0e\x04\x01\x03\x0c\x00", "datalink": 1002}
    # datalink 1001 (Apple PacketLogger): flags bit 0x02 marks command/event, not ACL
    pktlog_event = {"ts_us": 200, "flags": 0x02, "data": b"\x00" * 12, "datalink": 1001}
    assert extract_att([uart_event, pktlog_event]) == []
