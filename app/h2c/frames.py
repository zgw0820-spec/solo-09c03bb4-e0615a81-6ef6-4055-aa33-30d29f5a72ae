"""HTTP/2 framing layer (RFC 9113) — constants and 9-byte header helpers."""

from __future__ import annotations

import struct

#: RFC 9113 §3.5 connection preface (first 24 octets).
CONNECTION_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
PREFACE_LENGTH = 24
FRAME_HEADER_LENGTH = 9

# Frame types accepted by this workbench.
DATA = 0x0
HEADERS = 0x1
RST_STREAM = 0x2
SETTINGS = 0x4
WINDOW_UPDATE = 0x8
CONTINUATION = 0x9
ALLOWED_TYPES = frozenset(
    {DATA, HEADERS, RST_STREAM, SETTINGS, WINDOW_UPDATE, CONTINUATION}
)
TYPE_NAMES = {
    DATA: "DATA",
    HEADERS: "HEADERS",
    RST_STREAM: "RST_STREAM",
    SETTINGS: "SETTINGS",
    WINDOW_UPDATE: "WINDOW_UPDATE",
    CONTINUATION: "CONTINUATION",
}

# Flags.
END_STREAM = 0x1
ACK = 0x1
END_HEADERS = 0x4
PADDED = 0x8
PRIORITY = 0x20

# Setting identifiers.
HEADER_TABLE_SIZE = 0x1
MAX_CONCURRENT_STREAMS = 0x3
MAX_FRAME_SIZE = 0x5
INITIAL_WINDOW_SIZE = 0x4
KNOWN_SETTINGS = {
    HEADER_TABLE_SIZE,
    MAX_CONCURRENT_STREAMS,
    MAX_FRAME_SIZE,
    INITIAL_WINDOW_SIZE,
}

DEFAULT_HEADER_TABLE_SIZE = 4096
DEFAULT_MAX_CONCURRENT = 100
DEFAULT_MAX_FRAME_SIZE = 16384
DEFAULT_INITIAL_WINDOW = 65535
DEFAULT_CONNECTION_WINDOW = 65535

LIMITS = {
    HEADER_TABLE_SIZE: (0, 2**32 - 1),
    MAX_CONCURRENT_STREAMS: (0, 2**32 - 1),
    # RFC 9113 §6.5.2 legal range.
    MAX_FRAME_SIZE: (16384, 16777215),
    INITIAL_WINDOW_SIZE: (0, 2**31 - 1),
}

# User-facing upper bounds applied when building reproduction sets.
MAX_USER_FRAME_SIZE = 16777215
MAX_USER_TABLE_SIZE = 4096
MAX_USER_CONCURRENCY = 128


class FrameError(ValueError):
    """Fatal framing error carrying an HTTP/2 error code where applicable."""

    def __init__(self, message: str, error_code: int = 0x1) -> None:
        super().__init__(message)
        self.error_code = error_code


def read_frame_header(source) -> tuple[int, int, int, int]:
    """Read a frame header from a binary file object.

    Returns ``(length, frame_type, flags, stream_id)`` or raises
    :class:`FrameError` on a truncated header.
    """
    header = source.read(FRAME_HEADER_LENGTH)
    if not header:
        raise EOFError
    if len(header) < FRAME_HEADER_LENGTH:
        raise FrameError("frame header truncated (fewer than 9 bytes remain)")
    length = int.from_bytes(header[:3], "big")
    frame_type = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
    return length, frame_type, flags, stream_id


def pack_frame_header(
    length: int, frame_type: int, flags: int, stream_id: int
) -> bytes:
    return length.to_bytes(3, "big") + bytes(
        [frame_type, flags]
    ) + struct.pack(">I", stream_id & 0x7FFFFFFF)


def write_frame(
    target, frame_type: int, flags: int, stream_id: int, payload: bytes
) -> None:
    target.write(pack_frame_header(len(payload), frame_type, flags, stream_id))
    target.write(payload)
