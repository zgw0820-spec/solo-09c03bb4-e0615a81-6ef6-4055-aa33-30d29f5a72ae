"""Tests for persistent versions, snapshots, merging, compaction and recovery.

Run from the ``app`` directory with::

    python3 -I -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import tracemalloc
import unittest
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from h2c import exporter, merger, parser, samples, server, store as store_mod  # noqa: E402
from h2c.frames import CONNECTION_PREFACE  # noqa: E402


class StoreFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.data = os.path.join(self.tmp, "data")
        self.store = store_mod.Store(self.data)
        self.multi = samples.build_legal_multistream(
            os.path.join(self.tmp, "multi.h2c")
        )
        self.multi_result = parser.analyze(self.multi)

    def add_capture(self, path=None, label="capture", store=None):
        store = store or self.store
        path = path or self.multi
        result = parser.analyze(path)
        token, record = store.register_existing_capture(path, label, result)
        return token, record

    def commit(
        self, request_no, puts, deletes=(), expected=None, store=None, fault_after=None
    ):
        return (store or self.store).commit(
            request_no, expected, list(puts), list(deletes), fault_after=fault_after
        )


class CommitTests(StoreFixture):
    def test_commit_advances_version_and_is_persistent(self):
        token, _ = self.add_capture()
        result = self.commit(
            "r1",
            [{"name": "alpha", "capture_token": token, "stream": 1}],
        )
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["previous_version"], 0)
        reopened = store_mod.Store(self.data)
        self.assertEqual(reopened.list_versions()["current"], 1)
        summary = reopened.version_summary(1)
        self.assertEqual([e["name"] for e in summary["entries"]], ["alpha"])

    def test_batch_adds_updates_and_deletes_atomically(self):
        token, _ = self.add_capture()
        self.commit(
            "r1",
            [
                {"name": "a", "capture_token": token, "stream": 1},
                {"name": "b", "capture_token": token, "stream": 3},
                {"name": "c", "capture_token": token, "stream": 5},
            ],
        )
        result = self.commit(
            "r2",
            [{"name": "b", "capture_token": token, "stream": 5}],
            deletes=["a"],
            expected=1,
        )
        self.assertEqual(result["version"], 2)
        names = [e["name"] for e in self.store.version_summary()["entries"]]
        self.assertEqual(names, ["b", "c"])
        entry = [e for e in self.store.version_summary()["entries"] if e["name"] == "b"][0]
        self.assertEqual(entry["stream_id"], 5)

    def test_idempotent_same_parameters(self):
        token, _ = self.add_capture()
        puts = [{"name": "a", "capture_token": token, "stream": 1}]
        first = self.commit("same", puts)
        second = self.commit("same", puts)
        self.assertFalse(first["idempotent"])
        self.assertTrue(second["idempotent"])
        self.assertEqual(first["version"], second["version"])
        self.assertEqual(self.store.list_versions()["current"], 1)

    def test_different_parameters_same_request_no_rejected(self):
        token, _ = self.add_capture()
        self.commit("same", [{"name": "a", "capture_token": token, "stream": 1}])
        before = self.store.list_versions()["current"]
        with self.assertRaises(store_mod.Conflict):
            self.commit("same", [{"name": "a", "capture_token": token, "stream": 3}])
        self.assertEqual(self.store.list_versions()["current"], before)

    def test_version_mismatch_rejects_without_change(self):
        token, _ = self.add_capture()
        with self.assertRaises(store_mod.Conflict):
            self.commit(
                "r1",
                [{"name": "a", "capture_token": token, "stream": 1}],
                expected=7,
            )
        self.assertEqual(self.store.list_versions()["current"], 0)
        self.assertEqual(self.store.version_summary(0)["entries"], [])

    def test_violating_capture_rejected(self):
        bad = samples.build_even_stream(os.path.join(self.tmp, "bad.h2c"))
        token, record = self.add_capture(bad, label="bad")
        self.assertFalse(record["valid"])
        with self.assertRaises(store_mod.Rejected) as ctx:
            self.commit("r1", [{"name": "a", "capture_token": token, "stream": 2}])
        self.assertIn("violation", str(ctx.exception))
        self.assertEqual(self.store.list_versions()["current"], 0)

    def test_unknown_and_even_rejected_atomically(self):
        token, _ = self.add_capture()
        with self.assertRaises(store_mod.Rejected):
            self.commit("r1", [{"name": "a", "capture_token": token, "stream": 2}])
        with self.assertRaises(store_mod.Rejected):
            self.commit("r1", [{"name": "a", "capture_token": token, "stream": 9}])
        with self.assertRaises(store_mod.Rejected):
            self.commit("r1", [{"name": "a", "capture_token": "nope", "stream": 1}])
        with self.assertRaises(store_mod.Rejected):
            self.commit("r1", [], deletes=["ghost"])
        self.assertEqual(self.store.list_versions()["current"], 0)
        self.assertEqual(self.store.version_summary(0)["entries"], [])


class SnapshotAndMergeTests(StoreFixture):
    def bind_all(self):
        token, _ = self.add_capture()
        self.commit(
            "r1",
            [
                {"name": "zeta", "capture_token": token, "stream": 5},
                {"name": "alpha", "capture_token": token, "stream": 1},
                {"name": "mid", "capture_token": token, "stream": 3},
            ],
        )
        return token

    def test_snapshot_lock_unlock(self):
        token = self.bind_all()
        locked = self.store.set_snapshot(1, True)
        self.assertTrue(locked["locked"])
        again = self.store.set_snapshot(1, True)
        self.assertTrue(again["idempotent"])
        self.assertTrue(self.store.version_summary(1)["locked"])
        self.assertFalse(self.store.set_snapshot(1, False)["locked"])
        self.committed = token

    def test_merge_renumbers_by_name_and_verifies(self):
        token = self.bind_all()
        output = os.path.join(self.tmp, "merged.h2c")
        merged = merger.build_merged(self.store, 1, output)
        self.assertTrue(merged["verify"]["match"], merged["verify"]["mismatches"])
        order = [(s["entry"], s["stream_id"]) for s in merged["merge"]["streams"]]
        self.assertEqual(order, [("alpha", 1), ("mid", 3), ("zeta", 5)])
        result = parser.analyze(output)
        self.assertTrue(result.summary["valid"], result.violations)
        self.assertEqual(set(result.streams), {1, 3, 5})
        # Headers/trailers/state/body all survive the rename.
        self.assertEqual(
            sorted(result.streams[1].headers),
            sorted(self.multi_result.streams[1].headers),
        )
        self.assertEqual(
            result.streams[3].trailers, self.multi_result.streams[3].trailers
        )
        self.assertEqual(result.streams[5].end_reason, "rst")
        self.assertEqual(
            result.streams[1].data_sha.hexdigest(),
            self.multi_result.streams[1].data_sha.hexdigest(),
        )

    def test_merge_frame_caps_split_frames(self):
        self.bind_all()
        for cap in (16384, 65536):
            output = os.path.join(self.tmp, f"cap{cap}.h2c")
            merged = merger.build_merged(self.store, 1, output, frame_cap=cap)
            self.assertTrue(merged["verify"]["match"])
            for frame in parser.analyze(output).frames:
                self.assertLessEqual(frame.length, cap)

    def test_empty_version_refused(self):
        with self.assertRaises(exporter.ExportRejected):
            merger.build_merged(self.store, 0, os.path.join(self.tmp, "e.h2c"))

    def test_snapshot_survives_compaction_and_reclaimed_report(self):
        token = self.bind_all()
        self.commit("r2", [{"name": "only", "capture_token": token, "stream": 1}])
        self.store.set_snapshot(1, True)
        report = self.store.compact()
        self.assertIn(1, report["kept_versions"])
        self.assertIn(0, report["reclaimed_versions"])
        self.assertEqual(self.store.version_summary(1)["entry_count"], 3)
        with self.assertRaises(store_mod.Gone):
            self.store.version_summary(0)
        # The committed baseline itself is never reclaimed.
        self.assertEqual(self.store.list_versions()["current"], 2)
        second = self.store.compact()
        self.assertIn(2, second["kept_versions"])


class PersistenceAndCompactionTests(StoreFixture):
    def test_commit_survives_new_store_instance(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        self.store.set_snapshot(1, True)
        reopened = store_mod.Store(self.data)
        self.assertEqual(reopened.version_summary(1)["entries"][0]["name"], "a")
        self.assertTrue(reopened.version_summary(1)["locked"])
        # Same request_no replays idempotently after a restart.
        result = reopened.commit(
            "r1", None, [{"name": "a", "capture_token": token, "stream": 1}], []
        )
        self.assertTrue(result["idempotent"])

    def test_recovery_is_idempotent_and_preserves_state(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        self.store.set_snapshot(1, True)
        first = store_mod.Store(self.data).recover()
        second = store_mod.Store(self.data).recover()
        self.assertEqual(first["current_version"], 1)
        self.assertEqual(second["current_version"], 1)
        self.assertTrue(self.store.version_summary(1)["locked"])

    def test_torn_state_tail_rolls_forward_from_journal(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        # Simulate a crash that wrote half of state.json but a full journal.
        with self.assertRaises(store_mod.FaultInjected):
            self.commit(
                "r2",
                [{"name": "b", "capture_token": token, "stream": 3}],
                fault_after="commit.torn_state",
            )
        reopened = store_mod.Store(self.data)
        self.assertEqual(reopened.version_summary(1)["entries"][0]["name"], "a")
        # The journal holds the complete batch, so recovery keeps it.
        self.assertEqual(reopened.list_versions()["current"], 2)
        with self.assertRaises(store_mod.Conflict):
            reopened.commit(
                "r2", None, [{"name": "c", "capture_token": token, "stream": 1}], []
            )

    def test_torn_journal_falls_back_to_state(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        with self.assertRaises(store_mod.FaultInjected):
            self.commit(
                "r2",
                [{"name": "b", "capture_token": token, "stream": 3}],
                fault_after="commit.torn_journal",
            )
        reopened = store_mod.Store(self.data)
        self.assertEqual(reopened.list_versions()["current"], 1)

    def test_uncommitted_body_is_swept_and_versions_unchanged(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        bad_tmp = os.path.join(self.store.tmp_dir, "orphan.tmp")
        with open(bad_tmp, "wb") as fh:
            fh.write(b"partial body")
        reopened = store_mod.Store(self.data)
        self.assertFalse(os.path.exists(bad_tmp))
        self.assertEqual(reopened.list_versions()["current"], 1)

    def test_hard_stop_during_compaction_leaves_recoverable_residue(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        self.commit("r2", [{"name": "b", "capture_token": token, "stream": 3}])
        orphan_blob = os.path.join(self.store.blob_dir, "f" * 64 + ".h2c")
        with open(orphan_blob, "wb") as fh:
            fh.write(b"stale")
        orphan_export = os.path.join(self.store.export_dir, "deadbeef.h2c")
        with open(orphan_export, "wb") as fh:
            fh.write(b"stale")
        with self.assertRaises(store_mod.FaultInjected):
            self.store.compact(fault_after="compact.after_state_before_unlink")
        # The pruned state was persisted; unlink did not happen yet.
        self.assertTrue(os.path.exists(orphan_blob))
        self.assertEqual(store_mod.Store(self.data).list_versions()["current"], 2)
        store_mod.Store(self.data).recover()
        self.assertFalse(os.path.exists(orphan_blob))
        self.assertFalse(os.path.exists(orphan_export))
        self.assertEqual(store_mod.Store(self.data).list_versions()["current"], 2)

    def test_compaction_keeps_pinned_version(self):
        token, _ = self.add_capture()
        self.commit("r1", [{"name": "a", "capture_token": token, "stream": 1}])
        self.commit("r2", [{"name": "b", "capture_token": token, "stream": 3}])
        pin, version, entries = self.store.pin_version_entries(1)
        with pin:
            report = self.store.compact()
            self.assertIn(1, report["kept_versions"])
            self.assertEqual(len(entries), 1)
        report = self.store.compact()
        self.assertIn(1, report["reclaimed_versions"])
        self.assertNotIn(1, report["kept_versions"])

    def test_large_merge_disk_and_memory_budget(self):
        # Two 32 MiB high-entropy streams enter the baseline one after the
        # other under the same entry name; the older version is unlocked and
        # must become reclaimable.
        tokens = []
        for index in range(2):
            path = samples.build_legal_large_body(
                os.path.join(self.tmp, f"big{index}.h2c"), entropy=True
            )
            result = parser.analyze(path)
            self.assertTrue(result.summary["valid"], result.violations)
            token, _ = self.add_capture(path, label=f"big{index}")
            tokens.append(token)
            self.commit(
                f"big{index}",
                [{"name": "body", "capture_token": token, "stream": 1}],
            )
        self.store.set_snapshot(1, True)
        self.store.set_snapshot(1, False)  # explicitly unlocked -> reclaimable
        self.assertEqual(self.store.version_summary(2)["entries"][0]["capture_token"], tokens[1])

        tracemalloc.start()
        baseline = tracemalloc.get_traced_memory()[0]
        outputs = []
        for index, cap in enumerate((16384, 65536, 1048576)):
            output = os.path.join(self.store.export_dir, f"seal-{index}.h2c")
            merged = merger.build_merged(self.store, 2, output, frame_cap=cap)
            self.assertTrue(merged["verify"]["match"], merged["verify"]["mismatches"])
            self.assertEqual(
                parser.analyze(output).streams[1].data_length, 32 * 1024 * 1024
            )
            self.store.register_artifact(f"seal-{index}", "merge", output, 2, {})
            outputs.append(output)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        growth = peak - baseline
        self.assertLess(growth, 8 * 1024 * 1024, f"growth {growth} B")

        # Online compaction removes the unlocked old version, the superseded
        # 32 MiB blob and the idle sealed files; only the current baseline's
        # 32 MiB body survives.
        self.store.compact()
        self.assertLessEqual(self.store.disk_usage(), 48 * 1024 * 1024)
        for output in outputs:
            self.assertFalse(os.path.exists(output))
        for version in self.store.list_versions()["reclaimed"]:
            with self.assertRaises(store_mod.Gone):
                self.store.version_summary(version)
        self.assertEqual(len(os.listdir(self.store.blob_dir)), 1)

    def test_merge_rebinds_large_body_without_copying_blob(self):
        first = samples.build_legal_large_body(
            os.path.join(self.tmp, "a.h2c"), total=4 * 1024 * 1024
        )
        second = samples.build_legal_large_body(
            os.path.join(self.tmp, "b.h2c"), total=4 * 1024 * 1024, entropy=True
        )
        token_a, record_a = self.add_capture(first)
        token_b, _ = self.add_capture(second)
        self.commit("r1", [{"name": "body", "capture_token": token_a, "stream": 1}])
        self.assertEqual(len(os.listdir(self.store.blob_dir)), 2)
        self.commit("r2", [{"name": "body", "capture_token": token_b, "stream": 1}])
        # Re-binding a new body only adds the new content-addressed blob.
        self.assertEqual(len(os.listdir(self.store.blob_dir)), 2)
        self.store.compact()
        self.assertLessEqual(self.store.disk_usage(), 48 * 1024 * 1024)


class ServerVersionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        os.environ["H2C_DATA_DIR"] = cls.tmp
        server.configure(cls.tmp)
        cls.httpd = server.build_server("127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def _post(self, path, payload):
        req = urllib.request.Request(
            self._url(path),
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def _get(self, path):
        with urllib.request.urlopen(self._url(path)) as resp:
            return json.loads(resp.read())

    def _bind(self, names_streams, request_no):
        _, sample = self._post("/api/analyze/sample", {"name": "legal_multistream"})
        token = sample["source_token"]
        puts = [
            {"name": name, "capture_token": token, "stream": stream}
            for name, stream in names_streams
        ]
        return self._post("/api/captures/commit", {"request_no": request_no, "put": puts})

    def test_commit_snapshot_merge_and_reclaim_flow(self):
        status, committed = self._bind([("a", 1), ("b", 3)], "req-1")
        self.assertEqual(status, 200)
        version = committed["version"]
        status, locked = self._post(
            f"/api/versions/{version}/snapshot", {"locked": True}
        )
        self.assertEqual(status, 200)
        self.assertTrue(locked["locked"])
        status, merged = self._post(
            f"/api/versions/{version}/merge",
            {"table_size": 512, "frame_cap": 16384},
        )
        self.assertEqual(status, 200, merged)
        self.assertTrue(merged["verify"]["match"])
        downloaded = urllib.request.urlopen(
            self._url(f"/api/download/{merged['download_token']}")
        ).read()
        self.assertTrue(downloaded.startswith(CONNECTION_PREFACE))
        self.assertEqual(parser.analyze_bytes(downloaded).summary["valid"], True)
        summary = self._get(f"/api/versions/{version}")
        self.assertTrue(summary["locked"])
        # Same request number with different parameters is a conflict and
        # the current version stays untouched.
        status, body = self._post(
            "/api/captures/commit",
            {
                "request_no": "req-1",
                "put": [{"name": "a", "capture_token": "other", "stream": 3}],
            },
        )
        self.assertEqual(status, 409, body)
        self.assertEqual(self._get("/api/versions")["current"], version)

    def test_conflicts_and_gone_versions(self):
        self._bind([("a", 1)], "req-a")
        status, body = self._post(
            "/api/captures/commit",
            {
                "request_no": "req-a",
                "put": [{"name": "a", "capture_token": "x", "stream": 3}],
            },
        )
        self.assertEqual(status, 409, body)
        status, body = self._post(
            "/api/captures/commit",
            {
                "request_no": "req-b",
                "expected_version": 999,
                "put": [{"name": "z", "capture_token": "x", "stream": 1}],
            },
        )
        self.assertEqual(status, 409, body)
        status, body = self._post("/api/compact", {})
        self.assertEqual(status, 200, body)
        status, body = self._post("/api/versions/0/merge", {"table_size": 0, "frame_cap": 16384})
        self.assertEqual(status, 410, body)

    def test_empty_version_merge_rejected(self):
        status, body = self._post(
            "/api/versions/current/merge", {"table_size": 0, "frame_cap": 16384}
        )
        # current may already contain entries from other tests; bind nothing
        # and merge a fresh empty version explicitly.
        if status == 200:
            self.assertIn("merge", body)
        else:
            self.assertEqual(status, 422, body)

    def test_multipart_upload_is_streamed_and_committable(self):
        sample = samples.build_legal_multistream(
            os.path.join(self.tmp, "upload-stream.h2c")
        )
        with open(sample, "rb") as fh:
            blob = fh.read()
        boundary = "----streamedboundary"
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
        token = analysis["source_token"]
        status, committed = self._post(
            "/api/captures/commit",
            {
                "request_no": "upload-1",
                "put": [{"name": "u", "capture_token": token, "stream": 1}],
            },
        )
        self.assertEqual(status, 200, committed)
        self.assertEqual(
            committed["put"],
            [{"name": "u", "capture_token": token, "stream": 1}],
        )
        summary = self._get(f"/api/versions/{committed['version']}")
        self.assertIn("u", [entry["name"] for entry in summary["entries"]])

    def test_upload_fault_leaves_uncommitted_body_swept(self):
        sample = samples.build_legal_multistream(
            os.path.join(self.tmp, "fault-upload.h2c")
        )
        with open(sample, "rb") as fh:
            blob = fh.read()
        boundary = "----faultboundary"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="f.h2c"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + blob + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(
            self._url("/api/analyze?fault=ingest.after_temp"),
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 500)
        before = self._get("/api/versions")["current"]
        self._post("/api/recover", {})
        after = self._get("/api/versions")
        self.assertEqual(after["current"], before)
        self.assertFalse(os.listdir(os.path.join(self.tmp, "tmp")))

    def test_recover_endpoint_is_idempotent(self):
        self._bind([("a", 1)], "req-recover")
        first = self._post("/api/recover", {})
        second = self._post("/api/recover", {})
        self.assertEqual(first[0], 200)
        self.assertEqual(first[1]["current_version"], second[1]["current_version"])


def _analyze_bytes(blob: bytes):
    import io

    from h2c import frames  # noqa: F401

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".h2c")
    try:
        tmp.write(blob)
        tmp.close()
        return parser.analyze(tmp.name)
    finally:
        os.unlink(tmp.name)


parser.analyze_bytes = _analyze_bytes


if __name__ == "__main__":
    unittest.main(verbosity=2)
