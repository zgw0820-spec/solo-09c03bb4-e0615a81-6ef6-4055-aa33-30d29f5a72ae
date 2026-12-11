"""End-to-end tests for the h2c workbench (stdlib unittest only).

Run from the ``app`` directory with::

    python3 -I -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import tracemalloc
import unittest
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from h2c import exporter, parser, samples, server  # noqa: E402
from h2c.frames import (  # noqa: E402
    CONNECTION_PREFACE,
    CONTINUATION,
    DATA,
    HEADERS,
    RST_STREAM,
    SETTINGS,
    WINDOW_UPDATE,
)
from h2c.hpack import (  # noqa: E402
    STATIC_INDEX_LIMIT,
    Decoder,
    Encoder,
    HpackError,
    decode_integer,
    decode_string,
    encode_integer,
)


class HpackTests(unittest.TestCase):
    def test_integer_roundtrip(self):
        for prefix in (4, 5, 6, 7):
            for value in (0, 1, 10, 126, 127, 128, 129, 1000, 2**20):
                blob = encode_integer(value, prefix, 0)
                decoded, pos = decode_integer(blob, 0, prefix)
                self.assertEqual(decoded, value)
                self.assertEqual(pos, len(blob))

    def test_huffman_forbidden(self):
        with self.assertRaises(HpackError):
            decode_string(b"\x84\x9d\x29\xad\xce", 0)

    def test_static_index_limit_enforced(self):
        decoder = Decoder()
        # Static entries 1..7 cover authority/method/path/scheme only.
        self.assertEqual(decoder.lookup(STATIC_INDEX_LIMIT)[0], ":scheme")
        with self.assertRaises(HpackError):
            decoder.lookup(STATIC_INDEX_LIMIT + 1)

    def test_encoder_uses_only_allowed_static_and_no_huffman(self):
        encoder = Encoder(4096)
        block = encoder.encode(
            [
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "http"),
                ("x-custom", "v" * 100),
            ]
        )
        decoder = Decoder(4096)
        decoded = decoder.decode(block)
        self.assertEqual(
            decoded,
            [
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "http"),
                ("x-custom", "v" * 100),
            ],
        )
        # Decode with a fresh restricted decoder: it rejects any Huffman bit.
        self.assertEqual(Decoder(4096).decode(block), decoded)
        # The large literal is placed in the dynamic table and re-indexed.
        second_block = encoder.encode([("x-custom", "v" * 100)])
        self.assertEqual(decoder.decode(second_block), [("x-custom", "v" * 100)])


class LegalSampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.paths = samples.materialize(self.tmp)

    def test_multistream_is_valid(self):
        result = parser.analyze(self.paths["legal_multistream"])
        self.assertTrue(result.summary["valid"], result.violations)
        self.assertEqual(set(result.streams), {1, 3, 5})
        self.assertTrue(all(sid & 1 for sid in result.streams))
        states = {sid: s.end_reason for sid, s in result.streams.items()}
        self.assertEqual(states[1], "end-stream")
        self.assertEqual(states[3], "end-stream")
        self.assertEqual(states[5], "rst")
        self.assertEqual(result.streams[3].trailers, [("x-trailer", "done")])

    def test_continuation_is_valid_and_closed(self):
        result = parser.analyze(self.paths["legal_continuation"])
        self.assertTrue(result.summary["valid"], result.violations)
        types = {f.frame_type for f in result.frames}
        self.assertIn(HEADERS, types)
        self.assertIn(CONTINUATION, types)
        self.assertTrue(
            any(f.flags & 0x4 for f in result.frames if f.frame_type == CONTINUATION)
        )

    def test_only_allowed_frame_types_and_no_padding_priority(self):
        for name in ("legal_multistream", "legal_continuation"):
            result = parser.analyze(self.paths[name])
            for frame in result.frames:
                self.assertIn(
                    frame.frame_type,
                    {DATA, HEADERS, RST_STREAM, SETTINGS, WINDOW_UPDATE, CONTINUATION},
                )
                self.assertFalse(frame.flags & (0x8 | 0x20), name)


class ViolationSampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.paths = samples.materialize(self.tmp)

    def _codes(self, name):
        result = parser.analyze(self.paths[name])
        self.assertFalse(result.summary["valid"])
        return [v.code for v in result.violations], result.violations

    def test_bad_preface(self):
        codes, violations = self._codes("bad_preface")
        self.assertEqual(codes, ["PREFACE_INVALID"])
        self.assertEqual(violations[0].offset, 0)
        self.assertTrue(violations[0].fatal)

    def test_padding_priority_rejected(self):
        codes, _ = self._codes("padded_headers")
        self.assertIn("UNSUPPORTED_PADDING_PRIORITY", codes)

    def test_truncated_tail(self):
        codes, violations = self._codes("truncated_tail")
        self.assertIn("HEADER_BLOCK_TRUNCATED", codes)
        self.assertTrue(any(v.fatal for v in violations))

    def test_connection_window_overdraw_only(self):
        codes, _ = self._codes("window_overdraw_connection")
        self.assertIn("WINDOW_OVERDRAWN_CONNECTION", codes)
        self.assertNotIn("WINDOW_OVERDRAWN_STREAM", codes)
        self.assertNotIn("FRAME_TOO_LARGE", codes)

    def test_stream_window_overdraw_only(self):
        codes, _ = self._codes("window_overdraw_stream")
        self.assertIn("WINDOW_OVERDRAWN_STREAM", codes)
        self.assertNotIn("WINDOW_OVERDRAWN_CONNECTION", codes)

    def test_even_stream(self):
        codes, violations = self._codes("even_stream")
        self.assertIn("STREAM_ID_EVEN", codes)
        self.assertIsNotNone(violations[0].frame_no)

    def test_non_increasing_stream(self):
        codes, _ = self._codes("non_increasing_stream")
        self.assertIn("STREAM_ID_ORDER", codes)

    def test_data_on_unknown_stream(self):
        codes, _ = self._codes("data_unknown_stream")
        self.assertIn("PROTOCOL_ERROR", codes)

    def test_frame_after_end_stream(self):
        codes, violations = self._codes("frame_after_end_stream")
        self.assertIn("STREAM_CLOSED", codes)
        offending = [v for v in violations if v.code == "STREAM_CLOSED"][0]
        self.assertIn("half-closed", offending.reason)
        self.assertTrue(offending.frame_no >= 1)

    def test_concurrency_exceeded(self):
        codes, _ = self._codes("concurrency_exceeded")
        self.assertIn("CONCURRENCY_EXCEEDED", codes)

    def test_huffman_policy(self):
        codes, violations = self._codes("huffman_headers")
        self.assertIn("HPACK_ERROR", codes)
        self.assertIn("huffman", violations[0].reason.lower())

    def test_frame_too_large_reports_offset(self):
        codes, violations = self._codes("frame_too_large")
        self.assertIn("FRAME_TOO_LARGE", codes)
        self.assertGreaterEqual(violations[0].offset, 24)

    def test_interleaved_header_block_is_fatal_but_streaming_continues(self):
        codes, violations = self._codes("interleaved_header_block")
        self.assertIn("HEADER_BLOCK_OPEN", codes)
        fatal = [v for v in violations if v.code == "HEADER_BLOCK_OPEN"]
        self.assertTrue(fatal[0].fatal)
        # The interrupting DATA frame must still be recorded with a valid
        # frame number and byte offset, proving its payload was skipped.
        result = parser.analyze(self.paths["interleaved_header_block"])
        offsets = [f.offset for f in result.frames]
        self.assertEqual(offsets, sorted(offsets))
        self.assertTrue(all(off >= 24 for off in offsets))
        # The trailing same-stream CONTINUATION is then unexpected.
        self.assertIn("CONTINUATION_UNEXPECTED", codes)

    def test_violations_carry_frame_number_and_offset(self):
        for name in (
            "even_stream",
            "window_overdraw_stream",
            "frame_too_large",
            "data_unknown_stream",
        ):
            _, violations = self._codes(name)
            for violation in violations:
                self.assertIsInstance(violation.frame_no, int)
                self.assertGreaterEqual(violation.offset, 0)
                self.assertTrue(violation.reason)


class ExportRoundTripTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.source = samples.build_legal_multistream(
            os.path.join(self.tmp, "multi.h2c")
        )
        self.result = parser.analyze(self.source)

    def _export(self, selection, **params):
        output = os.path.join(self.tmp, f"{uuid.uuid4().hex}.h2c")
        info = exporter.export_reproduction(
            self.source,
            output,
            self.result,
            selection,
            params.get("max_concurrent", 8),
            params.get("table_size", 1024),
            params.get("frame_cap", 16384),
        )
        return output, info

    def test_roundtrip_headers_state_body(self):
        output, info = self._export([1, 3, 5])
        verify = exporter.reimport_verify(self.result, output, [1, 3, 5])
        self.assertTrue(verify["match"], verify["mismatches"])
        reimported = parser.analyze(output)
        self.assertTrue(reimported.summary["valid"], reimported.violations)
        self.assertEqual(set(reimported.streams), {1, 3, 5})
        for sid in (1, 3, 5):
            self.assertEqual(
                reimported.streams[sid].headers,
                self.result.streams[sid].headers,
            )
            self.assertEqual(
                reimported.streams[sid].end_reason,
                self.result.streams[sid].end_reason,
            )
            self.assertEqual(
                reimported.streams[sid].data_sha.hexdigest(),
                self.result.streams[sid].data_sha.hexdigest(),
            )

    def test_even_and_missing_streams_rejected(self):
        for bad in ([2], [7], []):
            with self.assertRaises(exporter.ExportRejected):
                self._export(bad)

    def test_concurrency_cap_rejected(self):
        with self.assertRaises(exporter.ExportRejected):
            self._export([1, 3, 5], max_concurrent=2)

    def test_parameter_bounds_rejected(self):
        with self.assertRaises(exporter.ExportRejected):
            self._export([1], frame_cap=1024)
        with self.assertRaises(exporter.ExportRejected):
            self._export([1], table_size=99999)
        with self.assertRaises(exporter.ExportRejected):
            self._export([1], max_concurrent=0)

    def test_frame_splitting_and_window_replenishment(self):
        output, _ = self._export([1], frame_cap=16384, table_size=64)
        reimported = parser.analyze(output)
        self.assertTrue(reimported.summary["valid"], reimported.violations)
        for frame in reimported.frames:
            self.assertLessEqual(frame.length, 16384)
        # Exported DATA never overdraws either window by construction.
        self.assertFalse(
            any("WINDOW" in v.code for v in reimported.violations)
        )

    def test_continuation_source_roundtrip(self):
        source = samples.build_legal_continuation(
            os.path.join(self.tmp, "cont.h2c")
        )
        result = parser.analyze(source)
        output = os.path.join(self.tmp, "cont-out.h2c")
        exporter.export_reproduction(
            source, output, result, [1], 4, 256, 16384
        )
        verify = exporter.reimport_verify(result, output, [1])
        self.assertTrue(verify["match"], verify["mismatches"])

    def test_memory_growth_under_eight_mib_for_32m_body(self):
        big = samples.build_legal_large_body(
            os.path.join(self.tmp, "large.h2c")
        )
        size = os.path.getsize(big)
        self.assertGreaterEqual(size, 32 * 1024 * 1024)
        tracemalloc.start()
        baseline = tracemalloc.get_traced_memory()[0]
        result = parser.analyze(big)
        output = os.path.join(self.tmp, "large-out.h2c")
        exporter.export_reproduction(
            big, output, result, [1], 4, 256, 16384
        )
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        growth = peak - baseline
        self.assertLess(
            growth,
            8 * 1024 * 1024,
            f"memory growth {growth} exceeds 8 MiB for a 32 MiB body",
        )
        verify = exporter.reimport_verify(result, output, [1])
        self.assertTrue(verify["match"], verify["mismatches"])

    def test_exported_preface_is_24_bytes(self):
        output, _ = self._export([1])
        with open(output, "rb") as fh:
            self.assertEqual(fh.read(24), CONNECTION_PREFACE)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        os.environ["H2C_DATA_DIR"] = cls.tmp
        # Reload server module-level directories against the temp data root.
        cls.httpd = server.build_server("127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        import threading

        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def _post_json(self, path, payload):
        req = urllib.request.Request(
            self._url(path),
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())

    def test_health_stays_immutable(self):
        before = urllib.request.urlopen(self._url("/api/health")).read()
        for _ in range(3):
            now = urllib.request.urlopen(self._url("/api/health")).read()
            self.assertEqual(now, before)
        self.assertIn(b"alive", before)

    def test_index_page_served(self):
        page = urllib.request.urlopen(self._url("/")).read()
        self.assertIn(b"<!DOCTYPE html>", page)
        self.assertIn("h2c".encode(), page)

    def test_sample_analyze_and_export_flow(self):
        listing = json.loads(
            urllib.request.urlopen(self._url("/api/samples")).read()
        )
        names = {s["name"] for s in listing["samples"]}
        self.assertIn("legal_multistream", names)
        analysis = self._post_json(
            "/api/analyze/sample", {"name": "legal_multistream"}
        )
        self.assertTrue(analysis["valid"])
        exported = self._post_json(
            "/api/export",
            {
                "source_token": analysis["source_token"],
                "streams": [1, 3],
                "max_concurrent": 8,
                "table_size": 512,
                "frame_cap": 16384,
            },
        )
        self.assertTrue(exported["verify"]["match"])
        download = urllib.request.urlopen(
            self._url(f"/api/download/{exported['download_token']}")
        ).read()
        self.assertTrue(download.startswith(CONNECTION_PREFACE))

    def test_illegal_sample_reports_frame_and_offset(self):
        analysis = self._post_json(
            "/api/analyze/sample", {"name": "even_stream"}
        )
        self.assertFalse(analysis["valid"])
        violation = analysis["violations"][0]
        self.assertIn("frame_no", violation)
        self.assertIn("offset", violation)
        self.assertTrue(violation["reason"])

    def test_export_rejection_does_not_kill_service(self):
        analysis = self._post_json(
            "/api/analyze/sample", {"name": "legal_multistream"}
        )
        req = urllib.request.Request(
            self._url("/api/export"),
            data=json.dumps(
                {
                    "source_token": analysis["source_token"],
                    "streams": [2],
                    "max_concurrent": 8,
                    "table_size": 512,
                    "frame_cap": 16384,
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 422)
        # Service must still answer after the rejected request.
        health = json.loads(
            urllib.request.urlopen(self._url("/api/health")).read()
        )
        self.assertEqual(health["status"], "alive")
        self.assertEqual(
            health["current_capture"], "sample:legal_multistream"
        )

    def test_upload_binary_multipart(self):
        sample = samples.build_legal_multistream(
            os.path.join(self.tmp, "up.h2c")
        )
        with open(sample, "rb") as fh:
            blob = fh.read()
        boundary = "----workbenchboundary"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="up.h2c"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + blob + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(
            self._url("/api/analyze"),
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        analysis = json.loads(urllib.request.urlopen(req).read())
        self.assertTrue(analysis["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
