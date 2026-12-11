"""Streaming reproduction-set exporter.

Given a parsed capture and a subset of odd stream ids, the exporter replays
the original frame ordering but:

* re-encodes every selected header block with the restricted HPACK encoder
  (no Huffman, bounded dynamic table, static indices 1..7 only);
* splits header blocks and DATA frames at the user's single-frame cap;
* keeps both the connection and per-stream flow-control windows non-negative,
  emitting WINDOW_UPDATE frames before a frame that would overdraw them;
* never buffers DATA payloads — bytes are copied in 64 KiB chunks.

The result is a self-contained, RFC 9113-valid ``.h2c`` file containing only
the selected streams.
"""

from __future__ import annotations

import os

from . import frames as fr
from .frames import (
    CONNECTION_PREFACE,
    CONTINUATION,
    DATA,
    DEFAULT_CONNECTION_WINDOW,
    END_HEADERS,
    END_STREAM,
    HEADER_TABLE_SIZE,
    HEADERS,
    INITIAL_WINDOW_SIZE,
    MAX_CONCURRENT_STREAMS,
    MAX_FRAME_SIZE,
    RST_STREAM,
    SETTINGS,
    WINDOW_UPDATE,
    write_frame,
)
from .hpack import Encoder
from .parser import ParseResult, analyze

COPY_CHUNK = 64 * 1024


class ExportRejected(ValueError):
    """Raised when the requested reproduction set cannot be accepted."""


def validate_selection(
    result: ParseResult,
    selected: list[int],
    max_concurrent: int,
    table_size: int,
    frame_cap: int,
) -> list[int]:
    """Validate the reproduction-set parameters against the parsed capture."""
    if not selected:
        raise ExportRejected("at least one odd stream must be selected")
    selected_set = set(selected)
    if len(selected_set) != len(selected):
        raise ExportRejected("stream selection contains duplicates")
    for stream_id in selected:
        if not isinstance(stream_id, int) or stream_id <= 0:
            raise ExportRejected(f"stream id {stream_id!r} is not a positive integer")
        if not stream_id & 1:
            raise ExportRejected(f"stream {stream_id} is even; only odd client streams are allowed")
        if stream_id not in result.streams:
            raise ExportRejected(f"stream {stream_id} does not exist in the capture")
    if not 1 <= max_concurrent <= fr.MAX_USER_CONCURRENCY:
        raise ExportRejected(
            f"target concurrency must be within 1..{fr.MAX_USER_CONCURRENCY}"
        )
    if not 0 <= table_size <= fr.MAX_USER_TABLE_SIZE:
        raise ExportRejected(
            f"dynamic table cap must be within 0..{fr.MAX_USER_TABLE_SIZE}"
        )
    if not 16384 <= frame_cap <= fr.MAX_USER_FRAME_SIZE:
        raise ExportRejected(
            f"single-frame cap must be within 16384..{fr.MAX_USER_FRAME_SIZE}"
        )

    # Replay the original order; count selected streams that are in flight.
    in_flight: set[int] = set()
    peaks: dict[int, int] = {}
    opened: set[int] = set()
    for rec in result.frames:
        sid = rec.stream_id
        if sid not in selected_set:
            continue
        if rec.frame_type == HEADERS:
            stream = result.streams[sid]
            if stream.opened_frame == rec.number:
                in_flight.add(sid)
                opened.add(sid)
        if rec.frame_type == RST_STREAM or (
            rec.frame_type == DATA and rec.flags & END_STREAM
        ) or (
            rec.frame_type == HEADERS and rec.flags & END_STREAM
        ):
            in_flight.discard(sid)
        peaks[sid] = max(peaks.get(sid, 0), len(in_flight))
    missing = selected_set - opened
    if missing:
        raise ExportRejected(
            f"stream(s) {sorted(missing)} have no opening HEADERS in the capture"
        )
    # Opening order check: streams must be opened in increasing id order.
    openings = [
        rec.stream_id
        for rec in result.frames
        if rec.frame_type == HEADERS
        and rec.stream_id in selected_set
        and result.streams[rec.stream_id].opened_frame == rec.number
    ]
    if openings != sorted(openings):
        raise ExportRejected(
            "selected streams are not opened in strictly increasing id order "
            "in the original capture"
        )
    peak = max(peaks.values(), default=1)
    if peak > max_concurrent:
        raise ExportRejected(
            f"original ordering needs {peak} simultaneous in-flight streams, "
            f"exceeding target concurrency {max_concurrent}"
        )
    return sorted(selected)


def _write_initial_settings(
    target, max_concurrent: int, table_size: int, frame_cap: int
) -> None:
    target.write(CONNECTION_PREFACE)
    payload = b"".join(
        setting_id.to_bytes(2, "big") + value.to_bytes(4, "big")
        for setting_id, value in (
            (HEADER_TABLE_SIZE, table_size),
            (MAX_CONCURRENT_STREAMS, max_concurrent),
            (MAX_FRAME_SIZE, frame_cap),
            (INITIAL_WINDOW_SIZE, DEFAULT_CONNECTION_WINDOW),
        )
    )
    write_frame(target, SETTINGS, 0, 0, payload)


def _ensure_window(
    target, current: int, needed: int, stream_id: int
) -> int:
    """Emit WINDOW_UPDATE frames until at least ``needed`` bytes are available."""
    while current < needed:
        increment = max(needed - current, DEFAULT_CONNECTION_WINDOW)
        write_frame(
            target,
            WINDOW_UPDATE,
            0,
            stream_id,
            increment.to_bytes(4, "big"),
        )
        current += increment
    return current


def _write_header_block(
    target,
    stream_id: int,
    block: bytes,
    end_stream: bool,
    frame_cap: int,
) -> None:
    if len(block) <= frame_cap:
        flags = END_HEADERS | (END_STREAM if end_stream else 0)
        write_frame(target, HEADERS, flags, stream_id, block)
        return
    first = block[:frame_cap]
    write_frame(target, HEADERS, 0, stream_id, first)
    rest = block[frame_cap:]
    while len(rest) > frame_cap:
        write_frame(target, CONTINUATION, 0, stream_id, rest[:frame_cap])
        rest = rest[frame_cap:]
    flags = END_HEADERS | (END_STREAM if end_stream else 0)
    write_frame(target, CONTINUATION, flags, stream_id, rest)


def _copy_data(target, source, length: int) -> None:
    remaining = length
    while remaining:
        chunk = source.read(min(COPY_CHUNK, remaining))
        if not chunk:
            raise EOFError("source capture ended while copying DATA payload")
        target.write(chunk)
        remaining -= len(chunk)


def export_reproduction(
    source_path: str,
    output_path: str,
    result: ParseResult,
    selected: list[int],
    max_concurrent: int,
    table_size: int,
    frame_cap: int,
) -> dict:
    """Stream a new ``.h2c`` reproduction file for the selected streams."""
    order = validate_selection(
        result, selected, max_concurrent, table_size, frame_cap
    )
    selected_set = set(order)
    encoder = Encoder(table_size)

    # Per-stream output windows start at the default initial window size.
    out_stream_windows: dict[int, int] = {}
    out_connection_window = DEFAULT_CONNECTION_WINDOW
    # Remember which header blocks we have already emitted per stream.
    header_blocks_seen: dict[int, int] = {}
    emitted_frames = 0

    with open(source_path, "rb") as source, open(output_path, "wb") as target:
        _write_initial_settings(target, max_concurrent, table_size, frame_cap)
        emitted_frames += 1

        for rec in result.frames:
            sid = rec.stream_id
            if sid not in selected_set:
                continue
            stream = result.streams[sid]
            out_stream_windows.setdefault(sid, DEFAULT_CONNECTION_WINDOW)

            if rec.frame_type == SETTINGS or rec.frame_type == WINDOW_UPDATE:
                # Windows are re-derived by the exporter; original window
                # management frames (always on stream 0 here) are skipped.
                continue

            if rec.frame_type == HEADERS:
                block_index = header_blocks_seen.get(sid, 0)
                headers = stream.headers if block_index == 0 else stream.trailers
                header_blocks_seen[sid] = block_index + 1
                encoded = encoder.encode(headers)
                _write_header_block(
                    target,
                    sid,
                    encoded,
                    bool(rec.flags & END_STREAM),
                    frame_cap,
                )
                emitted_frames += 1 + max(
                    0, (len(encoded) - 1) // frame_cap
                )

            elif rec.frame_type == CONTINUATION:
                # Folded into the re-encoded HEADERS block above.
                continue

            elif rec.frame_type == RST_STREAM:
                source.seek(rec.payload_offset)
                payload = source.read(4)
                write_frame(target, RST_STREAM, 0, sid, payload)
                emitted_frames += 1

            elif rec.frame_type == DATA:
                end_stream = bool(rec.flags & END_STREAM)
                remaining = rec.length
                source.seek(rec.payload_offset)
                while remaining:
                    piece = min(frame_cap, remaining)
                    out_connection_window = _ensure_window(
                        target, out_connection_window, piece, 0
                    )
                    out_stream_windows[sid] = _ensure_window(
                        target, out_stream_windows[sid], piece, sid
                    )
                    flags = END_STREAM if end_stream and piece == remaining else 0
                    target.write(
                        fr.pack_frame_header(piece, DATA, flags, sid)
                    )
                    _copy_data(target, source, piece)
                    out_connection_window -= piece
                    out_stream_windows[sid] -= piece
                    remaining -= piece
                    emitted_frames += 1

    return {
        "output": os.path.basename(output_path),
        "selected_streams": order,
        "frames_written": emitted_frames,
        "settings": {
            "max_concurrent_streams": max_concurrent,
            "header_table_size": table_size,
            "max_frame_size": frame_cap,
            "initial_window_size": DEFAULT_CONNECTION_WINDOW,
        },
        "size_bytes": os.path.getsize(output_path),
    }


def _emit_data_frame(target, source, length: int, flags: int, stream_id: int) -> None:
    target.write(fr.pack_frame_header(length, DATA, flags, stream_id))
    _copy_data(target, source, length)


def reimport_verify(
    original: ParseResult, reproduction_path: str, selected: list[int]
) -> dict:
    """Re-parse an exported file and compare it with the original selection."""
    reimported = analyze(reproduction_path)
    mismatches: list[dict] = []
    selected_set = set(selected)

    if reimported.violations:
        mismatches.append(
            {
                "code": "REIMPORT_INVALID",
                "reason": "exported reproduction set itself fails validation",
                "violations": [v.as_dict() for v in reimported.violations],
            }
        )
    if set(reimported.streams) != selected_set:
        mismatches.append(
            {
                "code": "STREAM_SET_MISMATCH",
                "reason": "re-imported stream set does not match the selection",
                "expected": sorted(selected_set),
                "actual": sorted(reimported.streams),
            }
        )
    for sid in sorted(selected_set):
        old = original.streams.get(sid)
        new = reimported.streams.get(sid)
        if old is None or new is None:
            continue
        if old.headers != new.headers:
            mismatches.append(
                {
                    "code": "HEADERS_MISMATCH",
                    "stream_id": sid,
                    "expected": old.headers,
                    "actual": new.headers,
                }
            )
        if old.trailers != new.trailers:
            mismatches.append(
                {
                    "code": "TRAILERS_MISMATCH",
                    "stream_id": sid,
                    "expected": old.trailers,
                    "actual": new.trailers,
                }
            )
        if old.end_reason != new.end_reason:
            mismatches.append(
                {
                    "code": "STATE_MISMATCH",
                    "stream_id": sid,
                    "expected": {"state": old.state, "end_reason": old.end_reason},
                    "actual": {"state": new.state, "end_reason": new.end_reason},
                }
            )
        if old.data_sha.hexdigest() != new.data_sha.hexdigest():
            mismatches.append(
                {
                    "code": "BODY_MISMATCH",
                    "stream_id": sid,
                    "expected_sha256": old.data_sha.hexdigest(),
                    "actual_sha256": new.data_sha.hexdigest(),
                }
            )
        if old.data_length != new.data_length:
            mismatches.append(
                {
                    "code": "BODY_LENGTH_MISMATCH",
                    "stream_id": sid,
                    "expected": old.data_length,
                    "actual": new.data_length,
                }
            )
    return {
        "match": not mismatches,
        "mismatches": mismatches,
        "reimported_summary": reimported.summary,
    }
