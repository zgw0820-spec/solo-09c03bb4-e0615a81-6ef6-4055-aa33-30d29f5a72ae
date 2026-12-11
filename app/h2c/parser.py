"""Streaming h2c capture parser and protocol validator (RFC 9113 / RFC 7541).

The parser never holds DATA payloads in memory: frame bodies are read in fixed
chunks so a 32 MiB capture keeps a flat memory profile. Every violation is
reported with its frame number (1-based), absolute byte offset and reason.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from . import frames as fr
from .frames import (
    ACK,
    ALLOWED_TYPES,
    CONNECTION_PREFACE,
    CONTINUATION,
    DATA,
    DEFAULT_CONNECTION_WINDOW,
    DEFAULT_HEADER_TABLE_SIZE,
    DEFAULT_INITIAL_WINDOW,
    DEFAULT_MAX_CONCURRENT,
    DEFAULT_MAX_FRAME_SIZE,
    END_HEADERS,
    END_STREAM,
    HEADER_TABLE_SIZE,
    HEADERS,
    INITIAL_WINDOW_SIZE,
    MAX_CONCURRENT_STREAMS,
    MAX_FRAME_SIZE,
    PADDED,
    PRIORITY,
    RST_STREAM,
    SETTINGS,
    TYPE_NAMES,
    WINDOW_UPDATE,
    FrameError,
)
from .hpack import HpackError, Decoder

READ_CHUNK = 64 * 1024


@dataclass
class Violation:
    frame_no: int
    offset: int
    code: str
    reason: str
    fatal: bool = False

    def as_dict(self) -> dict:
        return {
            "frame_no": self.frame_no,
            "offset": self.offset,
            "code": self.code,
            "reason": self.reason,
            "fatal": self.fatal,
        }


@dataclass
class FrameRec:
    number: int
    offset: int
    length: int
    payload_offset: int
    frame_type: int
    flags: int
    stream_id: int
    data_length: int = 0  # DATA payload bytes (zero for all other types)


@dataclass
class StreamRec:
    stream_id: int
    opened_frame: int
    state: str = "open"  # open | half-closed | closed
    end_reason: str | None = None  # end-stream | rst | None (still open)
    headers: list[tuple[str, str]] = field(default_factory=list)
    trailers: list[tuple[str, str]] = field(default_factory=list)
    data_length: int = 0
    data_sha: "hashlib._Hash" = field(default_factory=hashlib.sha256)
    frame_count: int = 0
    header_block_count: int = 0
    window: int = DEFAULT_INITIAL_WINDOW
    saw_end_headers: bool = True
    rst_code: int | None = None

    def as_dict(self) -> dict:
        return {
            "stream_id": self.stream_id,
            "opened_frame": self.opened_frame,
            "state": self.state,
            "end_reason": self.end_reason,
            "headers": [list(h) for h in self.headers],
            "trailers": [list(h) for h in self.trailers],
            "data_length": self.data_length,
            "data_sha256": self.data_sha.hexdigest(),
            "frame_count": self.frame_count,
            "window_remaining": self.window,
            "rst_code": self.rst_code,
            "odd": bool(self.stream_id & 1),
        }


@dataclass
class ParseResult:
    summary: dict
    violations: list[Violation]
    frames: list[FrameRec]
    streams: dict[int, StreamRec]
    fatal: bool = False

    def as_dict(self) -> dict:
        data = dict(self.summary)
        data["violations"] = [v.as_dict() for v in self.violations]
        return data


class _Reader:
    def __init__(self, source) -> None:
        self.source = source
        self.offset = 0

    def read(self, count: int) -> bytes:
        chunk = self.source.read(count)
        self.offset += len(chunk)
        return chunk

    def skip(self, count: int, hasher=None) -> None:
        remaining = count
        while remaining:
            chunk = self.source.read(min(READ_CHUNK, remaining))
            if not chunk:
                raise FrameError(
                    f"frame payload truncated: expected {count} more byte(s)"
                )
            self.offset += len(chunk)
            remaining -= len(chunk)
            if hasher is not None:
                hasher.update(chunk)

    def seek(self, offset: int) -> None:
        self.source.seek(offset)
        self.offset = offset


def analyze(path: str, overrides: dict | None = None) -> ParseResult:
    """Parse and validate an h2c capture at ``path``."""
    overrides = overrides or {}
    violations: list[Violation] = []
    frames: list[FrameRec] = []
    streams: dict[int, StreamRec] = {}

    max_frame_size = overrides.get(MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE)
    max_concurrent = overrides.get(MAX_CONCURRENT_STREAMS, DEFAULT_MAX_CONCURRENT)
    setting_table_size = overrides.get(HEADER_TABLE_SIZE, DEFAULT_HEADER_TABLE_SIZE)
    initial_window = overrides.get(INITIAL_WINDOW_SIZE, DEFAULT_INITIAL_WINDOW)
    connection_window = DEFAULT_CONNECTION_WINDOW
    decoder = Decoder(setting_table_size)

    pending_stream: int | None = None
    pending_block = bytearray()
    pending_frame_no = 0
    pending_was_headers = False
    last_new_stream = 0
    frame_no = 0

    with open(path, "rb") as fh:
        reader = _Reader(fh)
        preface = reader.read(fr.PREFACE_LENGTH)
        if len(preface) < fr.PREFACE_LENGTH or preface != CONNECTION_PREFACE:
            violations.append(
                Violation(
                    0,
                    0,
                    "PREFACE_INVALID",
                    "missing or malformed 24-byte client connection preface "
                    "(RFC 9113 §3.5): expected 'PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n'",
                    fatal=True,
                )
            )
            return _build_result(
                path, violations, frames, streams, True,
                max_frame_size, max_concurrent, setting_table_size,
                initial_window, connection_window,
            )

        while True:
            frame_offset = reader.offset
            try:
                header = fr.read_frame_header(reader.source)
            except EOFError:
                break
            except FrameError as exc:
                violations.append(
                    Violation(frame_no + 1, frame_offset, "FRAME_TRUNCATED", str(exc), True)
                )
                return _build_result(
                    path, violations, frames, streams, True,
                    max_frame_size, max_concurrent, setting_table_size,
                    initial_window, connection_window,
                )
            reader.offset += fr.FRAME_HEADER_LENGTH
            length, frame_type, flags, stream_id = header
            frame_no += 1
            payload_offset = reader.offset

            def add(code: str, reason: str, fatal: bool = False) -> None:
                violations.append(Violation(frame_no, frame_offset, code, reason, fatal))

            def record() -> None:
                """Register the current frame once, even if a fatal error follows."""
                if frames and frames[-1].number == frame_no:
                    return
                frames.append(
                    FrameRec(
                        number=frame_no,
                        offset=frame_offset,
                        length=length,
                        payload_offset=payload_offset,
                        frame_type=frame_type,
                        flags=flags,
                        stream_id=stream_id,
                        data_length=length if frame_type == DATA else 0,
                    )
                )

            if length > max_frame_size:
                add(
                    "FRAME_TOO_LARGE",
                    f"{TYPE_NAMES.get(frame_type, frame_type)} payload {length} B "
                    f"exceeds negotiated MAX_FRAME_SIZE {max_frame_size} B",
                )
            if frame_type not in ALLOWED_TYPES:
                add(
                    "FRAME_UNEXPECTED",
                    f"frame type 0x{frame_type:x} is not allowed in this workbench "
                    "(only DATA/HEADERS/CONTINUATION/RST_STREAM/SETTINGS/WINDOW_UPDATE)",
                )
                try:
                    reader.skip(length)
                except FrameError as exc:
                    add("FRAME_TRUNCATED", str(exc), fatal=True)
                    record()
                    break

                continue

            # A pending header block forces same-stream CONTINUATION.
            if pending_stream is not None and (
                frame_type != CONTINUATION or stream_id != pending_stream
            ):
                add(
                    "HEADER_BLOCK_OPEN",
                    f"unclosed header block on stream {pending_stream} requires a "
                    f"same-stream CONTINUATION frame; got {TYPE_NAMES[frame_type]} "
                    f"on stream {stream_id}",
                    fatal=True,
                )
                interrupted = streams.get(pending_stream)
                if interrupted is not None:
                    interrupted.saw_end_headers = False
                pending_stream = None
                pending_block = bytearray()
                try:
                    reader.skip(length)
                except FrameError as exc:
                    add("FRAME_TRUNCATED", str(exc), fatal=True)
                    record()
                    break

                record()
                continue

            if frame_type == SETTINGS:
                if stream_id != 0:
                    add("PROTOCOL_ERROR", "SETTINGS must be on stream 0")
                if flags & ACK:
                    if length != 0:
                        add("FRAME_SIZE_ERROR", "SETTINGS ACK must carry an empty payload")
                    try:
                        reader.skip(length)
                    except FrameError as exc:
                        add("FRAME_TRUNCATED", str(exc), fatal=True)
                        record()
                        break

                else:
                    if length % 6 != 0:
                        add("FRAME_SIZE_ERROR", "SETTINGS payload length must be a multiple of 6")
                    payload = _safe_payload(reader, length, add)
                    if payload is None:
                        record()
                        break
                    for i in range(0, len(payload) - 5, 6):
                        setting_id = int.from_bytes(payload[i:i + 2], "big")
                        setting_val = int.from_bytes(payload[i + 2:i + 6], "big")
                        if setting_id not in fr.KNOWN_SETTINGS:
                            continue  # RFC 9113: unknown identifiers are ignored.
                        low, high = fr.LIMITS[setting_id]
                        if not low <= setting_val <= high:
                            add(
                                "SETTINGS_OUT_OF_RANGE",
                                f"SETTINGS identifier 0x{setting_id:x} value "
                                f"{setting_val} outside legal range {low}..{high}",
                            )
                            continue
                        if setting_id == MAX_FRAME_SIZE:
                            max_frame_size = setting_val
                        elif setting_id == MAX_CONCURRENT_STREAMS:
                            max_concurrent = setting_val
                        elif setting_id == HEADER_TABLE_SIZE:
                            setting_table_size = setting_val
                            decoder.table.max_size = setting_val
                        elif setting_id == INITIAL_WINDOW_SIZE:
                            delta = setting_val - initial_window
                            initial_window = setting_val
                            for stream in streams.values():
                                if stream.state != "closed":
                                    stream.window += delta
                                    if stream.window > 2**31 - 1:
                                        add(
                                            "FLOW_CONTROL_ERROR",
                                            f"INITIAL_WINDOW_SIZE overflows stream "
                                            f"{stream.stream_id} flow-control window",
                                        )
                                        stream.window = 2**31 - 1

            elif frame_type == WINDOW_UPDATE:
                bad_size = length != 4
                if bad_size:
                    add("FRAME_SIZE_ERROR", "WINDOW_UPDATE payload must be exactly 4 bytes")
                payload = _safe_payload(reader, length, add)
                if payload is None:
                    record()
                    break
                if bad_size:
                    pass  # size error recorded; do not interpret a malformed payload
                else:
                    increment = int.from_bytes(payload[:4], "big") & 0x7FFFFFFF
                    if increment == 0:
                        add("PROTOCOL_ERROR", "WINDOW_UPDATE increment must be non-zero")
                    elif stream_id == 0:
                        connection_window += increment
                    else:
                        stream = streams.get(stream_id)
                        if stream is None:
                            add("PROTOCOL_ERROR", f"WINDOW_UPDATE on unknown stream {stream_id}")
                        elif stream.state == "closed":
                            add(
                                "STREAM_CLOSED",
                                f"WINDOW_UPDATE on already-closed stream {stream_id}",
                            )
                        else:
                            stream.window += increment

            elif frame_type == RST_STREAM:
                if stream_id == 0:
                    add("PROTOCOL_ERROR", "RST_STREAM must not be on stream 0")
                if length != 4:
                    add("FRAME_SIZE_ERROR", "RST_STREAM payload must be exactly 4 bytes")
                payload = _safe_payload(reader, length, add)
                if payload is None:
                    record()
                    break
                stream = streams.get(stream_id)
                if stream is None:
                    add("PROTOCOL_ERROR", f"RST_STREAM on unknown stream {stream_id}")
                else:
                    stream.state = "closed"
                    stream.end_reason = "rst"
                    if len(payload) >= 4:
                        stream.rst_code = int.from_bytes(payload[:4], "big")

            elif frame_type == HEADERS:
                if stream_id == 0:
                    add("PROTOCOL_ERROR", "HEADERS must not be on stream 0")
                if flags & (PADDED | PRIORITY):
                    add(
                        "UNSUPPORTED_PADDING_PRIORITY",
                        "HEADERS padding and priority are forbidden; this workbench "
                        "only accepts unpadded, non-prioritized header blocks",
                    )
                stream = streams.get(stream_id)
                if stream is None:
                    if not stream_id & 1:
                        add(
                            "STREAM_ID_EVEN",
                            f"new client stream id {stream_id} must be odd (RFC 9113 §5.1.1)",
                        )
                    if stream_id <= last_new_stream:
                        add(
                            "STREAM_ID_ORDER",
                            f"new stream id {stream_id} must strictly increase; "
                            f"previous new stream was {last_new_stream}",
                        )
                    active = sum(
                        1 for s in streams.values() if s.state != "closed"
                    )
                    if active >= max_concurrent:
                        add(
                            "CONCURRENCY_EXCEEDED",
                            f"opening stream {stream_id} raises in-flight count to "
                            f"{active + 1}, over MAX_CONCURRENT_STREAMS={max_concurrent}",
                        )
                    stream = StreamRec(stream_id=stream_id, opened_frame=frame_no)
                    stream.window = initial_window
                    streams[stream_id] = stream
                    last_new_stream = max(last_new_stream, stream_id)
                elif stream.state == "closed":
                    add(
                        "STREAM_CLOSED",
                        f"HEADERS on already-closed stream {stream_id}",
                    )
                elif stream.state == "half-closed":
                    add(
                        "STREAM_CLOSED",
                        f"HEADERS on half-closed (END_STREAM sent) stream {stream_id}",
                    )
                stream.frame_count += 1
                payload = _safe_payload(reader, length, add)
                if payload is None:
                    record()
                    break
                pending_block = bytearray(payload)
                pending_stream = stream_id
                pending_frame_no = frame_no
                pending_was_headers = True
                if flags & END_HEADERS:
                    _close_header_block(
                        decoder, stream, pending_block, pending_frame_no,
                        flags, add, violations, setting_table_size,
                    )
                    pending_stream = None
                    pending_block = bytearray()
                    if flags & END_STREAM:
                        stream.state = "half-closed"
                        stream.end_reason = "end-stream"
                else:
                    stream.saw_end_headers = False

            elif frame_type == CONTINUATION:
                if stream_id == 0:
                    add("PROTOCOL_ERROR", "CONTINUATION must not be on stream 0")
                if not (flags & END_HEADERS):
                    pass  # more CONTINUATION frames may follow
                payload = _safe_payload(reader, length, add)
                if payload is None:
                    record()
                    break
                if pending_stream is None or stream_id != pending_stream:
                    add(
                        "CONTINUATION_UNEXPECTED",
                        f"CONTINUATION on stream {stream_id} without an open header block",
                    )
                    continue
                stream = streams[stream_id]
                stream.frame_count += 1
                pending_block.extend(payload)
                if flags & END_HEADERS:
                    _close_header_block(
                        decoder, stream, pending_block, pending_frame_no,
                        flags, add, violations, setting_table_size,
                    )
                    stream.saw_end_headers = True
                    pending_stream = None
                    pending_block = bytearray()

            elif frame_type == DATA:
                if stream_id == 0:
                    add("PROTOCOL_ERROR", "DATA must not be on stream 0")
                if flags & PADDED:
                    add(
                        "UNSUPPORTED_PADDING_PRIORITY",
                        "DATA padding is forbidden; only unpadded DATA frames are accepted",
                    )
                stream = streams.get(stream_id)
                if stream is None:
                    add("PROTOCOL_ERROR", f"DATA on unknown stream {stream_id}")
                    try:
                        reader.skip(length)
                    except FrameError as exc:
                        add("FRAME_TRUNCATED", str(exc), fatal=True)
                        record()
                        break

                else:
                    stream.frame_count += 1
                    if stream.state == "closed":
                        add("STREAM_CLOSED", f"DATA on already-closed stream {stream_id}")
                    elif stream.state == "half-closed":
                        add(
                            "STREAM_CLOSED",
                            f"DATA on half-closed (END_STREAM sent) stream {stream_id}",
                        )
                    if length > connection_window:
                        add(
                            "WINDOW_OVERDRAWN_CONNECTION",
                            f"DATA of {length} B overdraws connection window "
                            f"(remaining {connection_window} B)",
                        )
                    if stream is not None and length > stream.window:
                        add(
                            "WINDOW_OVERDRAWN_STREAM",
                            f"DATA of {length} B overdraws stream {stream_id} window "
                            f"(remaining {stream.window} B)",
                        )
                    connection_window -= length
                    if stream is not None:
                        stream.window -= length
                        try:
                            reader.skip(length, hasher=stream.data_sha)
                        except FrameError as exc:
                            add("FRAME_TRUNCATED", str(exc), fatal=True)
                            record()
                            break

                        stream.data_length += length
                    if flags & END_STREAM and stream is not None:
                        if stream.state != "closed":
                            stream.state = "half-closed"
                            stream.end_reason = "end-stream"

            record()

    if pending_stream is not None:
        violations.append(
            Violation(
                pending_frame_no,
                0,
                "HEADER_BLOCK_TRUNCATED",
                f"header block on stream {pending_stream} is never closed by "
                "an END_HEADERS CONTINUATION (truncated capture)",
                fatal=True,
            )
        )

    return _build_result(
        path, violations, frames, streams,
        any(v.fatal for v in violations),
        max_frame_size, max_concurrent, setting_table_size,
        initial_window, connection_window,
    )


def _safe_payload(reader: _Reader, length: int, add) -> bytes | None:
    """Read a small (non-DATA) payload fully, marking truncation as fatal."""
    payload = reader.read(length)
    if len(payload) < length:
        add(
            "FRAME_TRUNCATED",
            f"frame payload truncated: expected {length} B, got {len(payload)} B",
            fatal=True,
        )
        return None
    return payload


def _close_header_block(
    decoder: Decoder,
    stream: StreamRec,
    block: bytearray,
    frame_no: int,
    flags: int,
    add,
    violations: list[Violation],
    table_cap: int,
) -> None:
    try:
        decoded = decoder.decode(bytes(block))
    except HpackError as exc:
        add("HPACK_ERROR", f"header block decode failed on frame {frame_no}: {exc}")
        stream.header_block_count += 1
        return
    # The first completed block on a stream carries request/response headers;
    # every later block (e.g. END_STREAM trailers) is recorded separately.
    if stream.header_block_count == 0:
        stream.headers.extend(decoded)
    else:
        stream.trailers.extend(decoded)
    stream.header_block_count += 1


def _build_result(
    path: str,
    violations: list[Violation],
    frames: list[FrameRec],
    streams: dict[int, StreamRec],
    fatal: bool,
    max_frame_size: int,
    max_concurrent: int,
    table_size: int,
    initial_window: int,
    connection_window: int,
) -> ParseResult:
    import os

    size = os.path.getsize(path)
    open_streams = [s.stream_id for s in streams.values() if s.state != "closed"]
    summary = {
        "file": os.path.basename(path),
        "size_bytes": size,
        "frame_count": len(frames),
        "stream_count": len(streams),
        "open_streams": open_streams,
        "negotiated": {
            "max_frame_size": max_frame_size,
            "max_concurrent_streams": max_concurrent,
            "header_table_size": table_size,
            "initial_window_size": initial_window,
            "connection_window_remaining": connection_window,
        },
        "violation_count": len(violations),
        "fatal": fatal,
        "valid": not violations,
        "streams": [streams[k].as_dict() for k in sorted(streams)],
    }
    return ParseResult(summary, violations, frames, streams, fatal)
