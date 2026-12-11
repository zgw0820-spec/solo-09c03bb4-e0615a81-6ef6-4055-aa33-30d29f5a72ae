"""Deterministic ``.h2c`` sample-capture builder.

Samples fall into five families used by both the web workbench and the test
suite:

* legal captures (multi-stream, CONTINUATION, RST, large streamed body);
* framing violations (bad preface, padding/priority flags, truncated tail);
* flow-control violations (connection and stream window overdraw);
* identifier mismatches (even stream id, non-increasing ids, unknown stream);
* HPACK policy violations (Huffman string, static index beyond 1..7).
"""

from __future__ import annotations

import hashlib
import os

from . import frames as fr
from .frames import (
    ACK,
    CONNECTION_PREFACE,
    CONTINUATION,
    DATA,
    END_HEADERS,
    END_STREAM,
    HEADERS,
    PADDED,
    PRIORITY,
    RST_STREAM,
    SETTINGS,
    WINDOW_UPDATE,
    write_frame,
)
from .hpack import Encoder, encode_string


def _settings_payload(**overrides) -> bytes:
    mapping = {
        fr.HEADER_TABLE_SIZE: overrides.get("table", 4096),
        fr.MAX_CONCURRENT_STREAMS: overrides.get("concurrent", 100),
        fr.MAX_FRAME_SIZE: overrides.get("frame", 16384),
        fr.INITIAL_WINDOW_SIZE: overrides.get("window", 65535),
    }
    return b"".join(
        sid.to_bytes(2, "big") + value.to_bytes(4, "big")
        for sid, value in mapping.items()
    )


def _request_headers(encoder: Encoder, path: str) -> bytes:
    return encoder.encode(
        [
            (":method", "GET"),
            (":path", path),
            (":scheme", "http"),
            (":authority", "example.test"),
        ]
    )


def build_legal_multistream(path: str) -> str:
    """Three interleaved odd streams sharing one HPACK dynamic table."""
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, SETTINGS, ACK, 0, b"")
        for sid, url in ((1, "/a"), (3, "/b"), (5, "/c")):
            write_frame(
                out, HEADERS, END_HEADERS, sid, _request_headers(encoder, url)
            )
        # Stream 1 small body ending on DATA.
        write_frame(out, DATA, END_STREAM, 1, b"alpha-body")
        # Stream 3 ends directly on the trailer HEADERS block.
        trailers = encoder.encode([("x-trailer", "done")])
        write_frame(out, HEADERS, END_HEADERS | END_STREAM, 3, trailers)
        # Stream 5 is reset before any DATA.
        write_frame(out, RST_STREAM, 0, 5, (0x8).to_bytes(4, "big"))
        write_frame(out, WINDOW_UPDATE, 0, 0, (1024).to_bytes(4, "big"))
    return path


def build_legal_continuation(path: str) -> str:
    """A header block deliberately split across HEADERS + CONTINUATION."""
    encoder = Encoder(4096)
    block = encoder.encode(
        [
            (":method", "POST"),
            (":path", "/long"),
            (":scheme", "http"),
            (":authority", "example.test"),
            ("x-custom", "x" * 40000),
        ]
    )
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload(frame=16384))
        write_frame(out, HEADERS, 0, 1, block[:16384])
        rest = block[16384:]
        while len(rest) > 16384:
            write_frame(out, CONTINUATION, 0, 1, rest[:16384])
            rest = rest[16384:]
        write_frame(out, CONTINUATION, END_HEADERS | END_STREAM, 1, rest)
    return path


def build_legal_large_body(
    path: str, total: int = 32 * 1024 * 1024, entropy: bool = False
) -> str:
    """A streamed multi-MiB body used for the memory-growth tests.

    The body is split into legal DATA frames and both flow-control windows
    are replenished with WINDOW_UPDATE frames, so the capture validates with
    zero violations and may be bound into a regression-set version.
    ``entropy=True`` fills the body with incompressible bytes (deterministic
    SHA-256 expansion) instead of the repeating pattern.
    """
    encoder = Encoder(4096)
    pattern = b"0123456789abcdef" * 256  # 4 KiB repeating pattern
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(
            out,
            SETTINGS,
            0,
            0,
            _settings_payload(frame=16384, concurrent=4, window=65535),
        )
        write_frame(
            out, HEADERS, END_HEADERS, 1, _request_headers(encoder, "/large")
        )
        remaining = total
        chunk_index = 0
        connection_window = fr.DEFAULT_CONNECTION_WINDOW
        stream_window = fr.DEFAULT_INITIAL_WINDOW
        while remaining:
            piece = min(16384, remaining)
            # Replenish both windows *before* the frame that would overdraw
            # them, so the capture validates with zero violations.
            if connection_window < piece:
                write_frame(
                    out, WINDOW_UPDATE, 0, 0, fr.DEFAULT_CONNECTION_WINDOW.to_bytes(4, "big")
                )
                connection_window += fr.DEFAULT_CONNECTION_WINDOW
            if stream_window < piece:
                write_frame(
                    out, WINDOW_UPDATE, 0, 1, fr.DEFAULT_INITIAL_WINDOW.to_bytes(4, "big")
                )
                stream_window += fr.DEFAULT_INITIAL_WINDOW
            flags = END_STREAM if piece == remaining else 0
            out.write(fr.pack_frame_header(piece, DATA, flags, 1))
            if entropy:
                body = hashlib.sha256(
                    b"h2c-entropy-%d" % chunk_index
                ).digest() * (piece // 32 + 1)
                out.write(body[:piece])
                chunk_index += 1
            else:
                body_remaining = piece
                while body_remaining:
                    take = min(len(pattern), body_remaining)
                    out.write(pattern[:take])
                    body_remaining -= take
            remaining -= piece
            connection_window -= piece
            stream_window -= piece
    return path


def build_bad_preface(path: str) -> str:
    with open(path, "wb") as out:
        out.write(b"GET / HTTP/1.1\r\nHost: example\r\n\r\n")
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
    return path


def build_padded_headers(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        block = b"\x05" + encode_string("pad") + _request_headers(encoder, "/p")
        write_frame(out, HEADERS, END_HEADERS | PADDED | PRIORITY, 1, block)
    return path


def build_truncated_tail(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, 0, 1, _request_headers(encoder, "/cut"))
        # CONTINUATION promised by missing END_HEADERS, then abrupt EOF.
    return path


def build_window_overdraw_connection(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        # Per-stream window is large; the connection window stays at the
        # 65535-octet default, so only the connection window overdraws.
        write_frame(
            out, SETTINGS, 0, 0, _settings_payload(window=1 << 20)
        )
        write_frame(out, HEADERS, END_HEADERS, 1, _request_headers(encoder, "/w"))
        remaining = 70000
        while remaining:
            piece = min(16384, remaining)
            flags = END_STREAM if piece == remaining else 0
            out.write(fr.pack_frame_header(piece, DATA, flags, 1))
            out.write(b"x" * piece)
            remaining -= piece
    return path


def build_window_overdraw_stream(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        # Connection window is replenished; per-stream window stays at 1024.
        write_frame(out, SETTINGS, 0, 0, _settings_payload(window=1024))
        write_frame(out, WINDOW_UPDATE, 0, 0, (1 << 20).to_bytes(4, "big"))
        write_frame(out, HEADERS, END_HEADERS, 1, _request_headers(encoder, "/s"))
        write_frame(out, DATA, END_STREAM, 1, b"y" * 4096)
    return path


def build_even_stream(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, END_HEADERS | END_STREAM, 2, _request_headers(encoder, "/e"))
    return path


def build_non_increasing_stream(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, END_HEADERS | END_STREAM, 3, _request_headers(encoder, "/3"))
        write_frame(out, HEADERS, END_HEADERS | END_STREAM, 1, _request_headers(encoder, "/1"))
    return path


def build_data_unknown_stream(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, END_HEADERS, 1, _request_headers(encoder, "/u"))
        write_frame(out, DATA, END_STREAM, 7, b"orphan")
    return path


def build_concurrency_exceeded(path: str) -> str:
    """Three streams opened before any closes with a concurrency limit of 2."""
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(
            out, SETTINGS, 0, 0, _settings_payload(concurrent=2)
        )
        for sid, url in ((1, "/one"), (3, "/two"), (5, "/three")):
            write_frame(
                out, HEADERS, END_HEADERS, sid, _request_headers(encoder, url)
            )
        write_frame(out, DATA, END_STREAM, 1, b"1")
        write_frame(out, DATA, END_STREAM, 3, b"3")
        write_frame(out, DATA, END_STREAM, 5, b"5")
    return path


def build_frame_after_end_stream(path: str) -> str:
    """DATA after the stream already sent END_STREAM (half-closed violation)."""
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, END_HEADERS, 1, _request_headers(encoder, "/h"))
        write_frame(out, DATA, END_STREAM, 1, b"first")
        write_frame(out, DATA, END_STREAM, 1, b"late")
    return path


def build_interleaved_header_block(path: str) -> str:
    """HEADERS without END_HEADERS followed by a foreign frame (RFC violation)."""
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, 0, 1, _request_headers(encoder, "/i"))
        # A DATA frame on another stream interrupts the open header block.
        write_frame(out, DATA, END_STREAM, 3, b"interloper")
        write_frame(out, CONTINUATION, END_HEADERS | END_STREAM, 1, b"")
    return path


def build_huffman_headers(path: str) -> str:
    # Allowed indexed entry 2 (":method", "GET") followed by a literal with
    # incremental indexing whose value carries the forbidden Huffman bit.
    block = bytes(
        [0x82]  # indexed representation -> static entry 2
        + [0x42]  # literal with incremental indexing, name = static entry 2
        + [0x84, 0x9D, 0x29, 0xAD, 0xCE]  # Huffman-coded "GET" (RFC 7541 C.4)
    )
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload())
        write_frame(out, HEADERS, END_HEADERS | END_STREAM, 1, block)
    return path


def build_frame_too_large(path: str) -> str:
    encoder = Encoder(4096)
    with open(path, "wb") as out:
        out.write(CONNECTION_PREFACE)
        write_frame(out, SETTINGS, 0, 0, _settings_payload(frame=16384))
        write_frame(out, HEADERS, END_HEADERS | END_STREAM, 1, _request_headers(encoder, "/b"))
        write_frame(out, DATA, 0, 1, b"z" * 20000)
    return path


SAMPLE_BUILDERS = {
    "legal_multistream": build_legal_multistream,
    "legal_continuation": build_legal_continuation,
    "legal_large_body": build_legal_large_body,
    "bad_preface": build_bad_preface,
    "padded_headers": build_padded_headers,
    "truncated_tail": build_truncated_tail,
    "window_overdraw_connection": build_window_overdraw_connection,
    "window_overdraw_stream": build_window_overdraw_stream,
    "even_stream": build_even_stream,
    "non_increasing_stream": build_non_increasing_stream,
    "data_unknown_stream": build_data_unknown_stream,
    "huffman_headers": build_huffman_headers,
    "frame_too_large": build_frame_too_large,
    "interleaved_header_block": build_interleaved_header_block,
    "frame_after_end_stream": build_frame_after_end_stream,
    "concurrency_exceeded": build_concurrency_exceeded,
}

SAMPLE_META = {
    "legal_multistream": ("合法 · 多流交错", True),
    "legal_continuation": ("合法 · CONTINUATION 拆块", True),
    "legal_large_body": ("合法 · 32 MiB 流式正文", True),
    "bad_preface": ("越界 · 前导错误", False),
    "padded_headers": ("越界 · 填充/优先级标志", False),
    "truncated_tail": ("断尾 · 头块未闭合", False),
    "window_overdraw_connection": ("透支 · 连接窗口", False),
    "window_overdraw_stream": ("透支 · 流窗口", False),
    "even_stream": ("失配 · 偶数新流", False),
    "non_increasing_stream": ("失配 · 流号未递增", False),
    "data_unknown_stream": ("失配 · 未知流 DATA", False),
    "huffman_headers": ("越界 · 哈夫曼/静态索引超限", False),
    "frame_too_large": ("越界 · 单帧超上限", False),
    "interleaved_header_block": ("失配 · 头块被异帧打断", False),
    "frame_after_end_stream": ("失配 · END_STREAM 后再发帧", False),
    "concurrency_exceeded": ("越界 · 在途流超 MAX_CONCURRENT_STREAMS", False),
}


def materialize(directory: str, include_large: bool = False) -> dict[str, str]:
    os.makedirs(directory, exist_ok=True)
    paths: dict[str, str] = {}
    for name, builder in SAMPLE_BUILDERS.items():
        if name == "legal_large_body" and not include_large:
            continue
        target = os.path.join(directory, f"{name}.h2c")
        builder(target)
        paths[name] = target
    return paths
