"""Sealed-version merger.

A merged ``.h2c`` file folds the entries of one version into a single
connection: entry names are sorted, the selected streams are renumbered to
the next odd ids ``1, 3, 5, ...`` and every header block is re-encoded with
the restricted HPACK encoder under the requested dynamic-table cap.  DATA is
copied in 64 KiB pieces, frames are split at the single-frame cap, and
WINDOW_UPDATE frames are emitted before either flow-control window could be
overdrawn.

Empty versions are refused.  The produced file is re-imported and compared
against the version metadata (headers, trailers, final state, body hash and
length) so a merge is only reported as successful when the re-import is
violation-free and field-for-field identical.
"""

from __future__ import annotations

import os

from . import frames as fr
from .exporter import ExportRejected, _ensure_window, _write_initial_settings
from .frames import (
    CONTINUATION,
    DATA,
    DEFAULT_CONNECTION_WINDOW,
    END_HEADERS,
    END_STREAM,
    HEADERS,
    RST_STREAM,
    write_frame,
)
from .hpack import Encoder
from .parser import analyze
from .store import Store

COPY_CHUNK = 64 * 1024


def _collect_stream_frames(result, stream_id: int) -> dict:
    """Index the frames of one stream: DATA offsets/lengths, RST payload offset."""
    data_frames: list[tuple[int, int]] = []
    rst_offset: int | None = None
    for rec in result.frames:
        if rec.stream_id != stream_id:
            continue
        if rec.frame_type == DATA:
            data_frames.append((rec.payload_offset, rec.length))
        elif rec.frame_type == RST_STREAM:
            rst_offset = rec.payload_offset
    return {"data": data_frames, "rst_offset": rst_offset}


def _write_header_block(target, stream_id, block, end_stream, frame_cap) -> int:
    """Emit a (possibly split) HEADERS/CONTINUATION block; return frame count."""
    frames_written = 0
    if len(block) <= frame_cap:
        flags = END_HEADERS | (END_STREAM if end_stream else 0)
        write_frame(target, HEADERS, flags, stream_id, block)
        return 1
    write_frame(target, HEADERS, 0, stream_id, block[:frame_cap])
    frames_written += 1
    rest = block[frame_cap:]
    while len(rest) > frame_cap:
        write_frame(target, CONTINUATION, 0, stream_id, rest[:frame_cap])
        frames_written += 1
        rest = rest[frame_cap:]
    flags = END_HEADERS | (END_STREAM if end_stream else 0)
    write_frame(target, CONTINUATION, flags, stream_id, rest)
    return frames_written + 1


def build_merged(
    store: Store,
    version: int,
    output_path: str,
    table_size: int = 1024,
    frame_cap: int = 16384,
) -> dict:
    """Merge a live version into ``output_path`` and re-import-verify it."""
    if not 0 <= table_size <= fr.MAX_USER_TABLE_SIZE:
        raise ExportRejected(
            f"dynamic table cap must be within 0..{fr.MAX_USER_TABLE_SIZE}"
        )
    if not 16384 <= frame_cap <= fr.MAX_USER_FRAME_SIZE:
        raise ExportRejected(
            f"single-frame cap must be within 16384..{fr.MAX_USER_FRAME_SIZE}"
        )

    pin, version, entries = store.pin_version_entries(version)
    with pin:
        if not entries:
            raise ExportRejected(f"version {version} is empty; nothing to merge")
        for entry in entries.values():
            if entry.get("end_reason") not in ("end-stream", "rst"):
                raise ExportRejected(
                    f"entry {entry['name']!r} (stream {entry['stream_id']}) is still "
                    "open; only closed streams can be sealed into a merged capture"
                )
        ordered = sorted(entries.values(), key=lambda item: item["name"])
        expected: dict[int, dict] = {}
        plan: list[dict] = []
        next_stream = 1
        for entry in ordered:
            expected[next_stream] = entry
            plan.append({"entry": entry, "stream_id": next_stream})
            next_stream += 2

        # Open each capture once; index only the streams we need.
        captures: dict[str, dict] = {}
        sources: dict[str, object] = {}
        try:
            for item in plan:
                entry = item["entry"]
                token = entry["capture_token"]
                if token not in sources:
                    capture = store.capture(token)
                    path = store.capture_path(capture)
                    if not os.path.exists(path):
                        raise ExportRejected(
                            f"capture {token!r} is no longer available"
                        )
                    result = analyze(path)
                    if result.violations:
                        raise ExportRejected(
                            f"capture {token!r} no longer validates cleanly"
                        )
                    captures[token] = result
                    sources[token] = open(path, "rb")
                item["frames"] = _collect_stream_frames(
                    captures[token], entry["stream_id"]
                )

            encoder = Encoder(table_size)
            connection_window = DEFAULT_CONNECTION_WINDOW
            stream_windows: dict[int, int] = {}
            emitted = 0

            with open(output_path, "wb") as target:
                _write_initial_settings(
                    target, max(1, len(plan)), table_size, frame_cap
                )
                emitted += 1
                for item in plan:
                    entry = item["entry"]
                    sid = item["stream_id"]
                    frames = item["frames"]
                    stream_windows[sid] = DEFAULT_CONNECTION_WINDOW
                    rst = entry.get("end_reason") == "rst"
                    headers = [tuple(h) for h in entry.get("headers", [])]
                    trailers = [tuple(h) for h in entry.get("trailers", [])]

                    # END_STREAM belongs to trailers when they exist, else to
                    # the last DATA frame, else to the request HEADERS.
                    end_on_headers = (
                        not trailers and not frames["data"] and not rst
                    )
                    block = encoder.encode(headers)
                    emitted += _write_header_block(
                        target, sid, block, end_on_headers, frame_cap
                    )

                    payload_source = sources[entry["capture_token"]]
                    data_frames = frames["data"]
                    for index, (payload_offset, length) in enumerate(data_frames):
                        payload_source.seek(payload_offset)
                        if length == 0:
                            if index == len(data_frames) - 1 and not trailers and not rst:
                                write_frame(target, DATA, END_STREAM, sid, b"")
                                emitted += 1
                            continue
                        remaining = length
                        while remaining:
                            piece = min(frame_cap, remaining)
                            connection_window = _ensure_window(
                                target, connection_window, piece, 0
                            )
                            stream_windows[sid] = _ensure_window(
                                target, stream_windows[sid], piece, sid
                            )
                            last = (
                                piece == remaining
                                and index == len(data_frames) - 1
                                and not trailers
                                and not rst
                            )
                            flags = END_STREAM if last else 0
                            target.write(
                                fr.pack_frame_header(piece, DATA, flags, sid)
                            )
                            copied = 0
                            while copied < piece:
                                chunk = payload_source.read(
                                    min(COPY_CHUNK, piece - copied)
                                )
                                if not chunk:
                                    raise ExportRejected(
                                        "capture ended while copying DATA"
                                    )
                                target.write(chunk)
                                copied += len(chunk)
                            connection_window -= piece
                            stream_windows[sid] -= piece
                            remaining -= piece
                            emitted += 1

                    if trailers:
                        block = encoder.encode(trailers)
                        emitted += _write_header_block(
                            target, sid, block, not rst, frame_cap
                        )
                    if rst:
                        payload_source.seek(frames["rst_offset"])
                        rst_code = payload_source.read(4)
                        if len(rst_code) < 4:
                            rst_code = (entry.get("rst_code") or 0).to_bytes(
                                4, "big"
                            )
                        write_frame(target, RST_STREAM, 0, sid, rst_code)
                        emitted += 1
        finally:
            for handle in sources.values():
                try:
                    handle.close()
                except OSError:
                    pass

        info = {
            "version": version,
            "output": os.path.basename(output_path),
            "streams": [
                {
                    "entry": item["entry"]["name"],
                    "stream_id": item["stream_id"],
                    "capture_token": item["entry"]["capture_token"],
                    "source_stream_id": item["entry"]["stream_id"],
                }
                for item in plan
            ],
            "frames_written": emitted,
            "size_bytes": os.path.getsize(output_path),
            "settings": {
                "header_table_size": table_size,
                "max_frame_size": frame_cap,
                "initial_window_size": DEFAULT_CONNECTION_WINDOW,
                "max_concurrent_streams": max(1, len(plan)),
            },
        }
        verify = verify_merged(output_path, expected)
        return {"merge": info, "verify": verify}


def verify_merged(path: str, expected: dict[int, dict]) -> dict:
    """Re-import a merged file and compare it with the version metadata."""
    result = analyze(path)
    mismatches: list[dict] = []
    if result.violations:
        mismatches.append(
            {
                "code": "REIMPORT_INVALID",
                "reason": "merged capture fails validation",
                "violations": [v.as_dict() for v in result.violations],
            }
        )
    if set(result.streams) != set(expected):
        mismatches.append(
            {
                "code": "STREAM_SET_MISMATCH",
                "expected": sorted(expected),
                "actual": sorted(result.streams),
            }
        )
    for sid in sorted(set(expected) & set(result.streams)):
        entry = expected[sid]
        stream = result.streams[sid]
        if [tuple(h) for h in entry.get("headers", [])] != stream.headers:
            mismatches.append(
                {
                    "code": "HEADERS_MISMATCH",
                    "stream_id": sid,
                    "entry": entry["name"],
                    "expected": entry.get("headers"),
                    "actual": [list(h) for h in stream.headers],
                }
            )
        if [tuple(h) for h in entry.get("trailers", [])] != stream.trailers:
            mismatches.append(
                {
                    "code": "TRAILERS_MISMATCH",
                    "stream_id": sid,
                    "entry": entry["name"],
                    "expected": entry.get("trailers"),
                    "actual": [list(h) for h in stream.trailers],
                }
            )
        if entry.get("end_reason") != stream.end_reason:
            mismatches.append(
                {
                    "code": "STATE_MISMATCH",
                    "stream_id": sid,
                    "entry": entry["name"],
                    "expected": entry.get("end_reason"),
                    "actual": stream.end_reason,
                }
            )
        if entry.get("end_reason") == "rst" and entry.get(
            "rst_code"
        ) != stream.rst_code:
            mismatches.append(
                {
                    "code": "RST_CODE_MISMATCH",
                    "stream_id": sid,
                    "entry": entry["name"],
                    "expected": entry.get("rst_code"),
                    "actual": stream.rst_code,
                }
            )
        if entry.get("data_sha256") != stream.data_sha.hexdigest():
            mismatches.append(
                {
                    "code": "BODY_MISMATCH",
                    "stream_id": sid,
                    "entry": entry["name"],
                    "expected_sha256": entry.get("data_sha256"),
                    "actual_sha256": stream.data_sha.hexdigest(),
                }
            )
        if entry.get("data_length") != stream.data_length:
            mismatches.append(
                {
                    "code": "BODY_LENGTH_MISMATCH",
                    "stream_id": sid,
                    "entry": entry["name"],
                    "expected": entry.get("data_length"),
                    "actual": stream.data_length,
                }
            )
    return {
        "match": not mismatches,
        "mismatches": mismatches,
        "reimported_summary": result.summary,
    }
