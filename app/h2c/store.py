"""Persistent version store for regression sets.

The workbench keeps every source capture exactly once, content addressed by
its SHA-256 digest under ``<data>/blobs``.  Versions are immutable manifests
that *reference* those captures by token; adding a stream to a version (or
re-binding an existing name to a large body) therefore never copies body
bytes.  Only the version metadata (headers, trailers, hashes) is duplicated.

Persistence is crash safe:

* ``state.journal`` receives the complete next state first (atomic replace,
  ``fsync``), then ``state.json`` is replaced the same way.  Recovery picks
  the valid file with the highest epoch, so a torn state tail is replayed
  from the journal while a torn journal is simply discarded.
* Blobs are written to ``tmp/`` and renamed into place.  A crash before the
  rename leaves only residue in ``tmp/``; recovery removes it.
* Compaction first persists the pruned state, then unlinks files.  A crash
  between both steps leaves orphan files which recovery collects again.

All mutations are guarded by a re-entrant lock.  Read/write pins
(:meth:`Store.pin_version`, :meth:`Store.pin_capture`,
:meth:`Store.pin_artifact`, :meth:`Store.pin_output`) let online compaction
skip versions or files that a slow download, merge or commit is still using.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
import time
import uuid

from . import frames as fr
from . import parser as parser_mod

STATE_FORMAT = 1
READ_CHUNK = 64 * 1024


class StoreError(Exception):
    """Base class for store failures carrying an HTTP-ish status code."""

    status = 400


class Rejected(StoreError):
    """The request is well formed but violates a binding rule."""

    status = 422


class Conflict(StoreError):
    """Version or idempotency conflict; nothing was modified."""

    status = 409


class NotFound(StoreError):
    status = 404


class Gone(StoreError):
    """The version or artifact has been reclaimed by compaction."""

    status = 410


class FaultInjected(RuntimeError):
    """Raised by the deliberately injectable crash points used in tests."""


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(READ_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _empty_state() -> dict:
    now = time.time()
    return {
        "format": STATE_FORMAT,
        "epoch": 0,
        "updated_at": now,
        "current_version": 0,
        "next_version": 1,
        "versions": {
            "0": {
                "version": 0,
                "parent": None,
                "created": now,
                "locked": False,
                "entries": {},
            }
        },
        "reclaimed": {},
        "captures": {},
        "requests": {},
        "artifacts": {},
        "current_capture": None,
    }


class Store:
    """Filesystem-backed, thread-safe version/snapshot store."""

    def __init__(self, root: str) -> None:
        self.root = os.path.abspath(root)
        self.blob_dir = os.path.join(self.root, "blobs")
        self.tmp_dir = os.path.join(self.root, "tmp")
        self.spool_dir = os.path.join(self.root, "spool")
        self.export_dir = os.path.join(self.root, "exports")
        self.upload_dir = os.path.join(self.root, "uploads")
        for directory in (
            self.blob_dir,
            self.tmp_dir,
            self.spool_dir,
            self.export_dir,
            self.upload_dir,
        ):
            os.makedirs(directory, exist_ok=True)
        self.state_path = os.path.join(self.root, "state.json")
        self.journal_path = os.path.join(self.root, "state.journal")
        self._lock = threading.RLock()
        self._spool_lock = threading.Lock()
        self._spool_active: dict[str, float] = {}
        self._refs: dict[str, int] = {}
        self._state: dict = _empty_state()
        self.last_recovery: dict = {}
        self.recover()

    # ------------------------------------------------------------------
    # low level persistence
    # ------------------------------------------------------------------
    @staticmethod
    def _read_json(path: str) -> dict | None:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        if not isinstance(data, dict) or data.get("format") != STATE_FORMAT:
            return None
        if not isinstance(data.get("epoch"), int):
            return None
        return data

    @staticmethod
    def _dumps(payload: dict) -> str:
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    def _fsync_dir(self, path: str) -> None:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _atomic_write(self, path: str, text: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(
            self.tmp_dir, f".{os.path.basename(path)}.{uuid.uuid4().hex}.tmp"
        )
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        self._fsync_dir(os.path.dirname(path))

    def _select_state(self) -> tuple[dict, bool]:
        """Return ``(state, journal_applied)`` from the newest valid file."""
        state = self._read_json(self.state_path)
        journal = self._read_json(self.journal_path)
        if state is None and journal is None:
            return _empty_state(), False
        if journal is not None and (
            state is None or journal.get("epoch", 0) > state.get("epoch", 0)
        ):
            return journal, True
        return state or journal, False

    def _normalize(self, state: dict) -> dict:
        base = _empty_state()
        base.update(state)
        if not isinstance(base.get("versions"), dict):
            base["versions"] = _empty_state()["versions"]
        if not isinstance(base.get("captures"), dict):
            base["captures"] = {}
        if not isinstance(base.get("requests"), dict):
            base["requests"] = {}
        if not isinstance(base.get("artifacts"), dict):
            base["artifacts"] = {}
        if not isinstance(base.get("reclaimed"), dict):
            base["reclaimed"] = {}
        current = base.get("current_version", 0)
        if str(current) not in base["versions"]:
            # The current baseline may not be reclaimed; resurrect an empty
            # placeholder so the service stays usable.
            base["versions"][str(current)] = {
                "version": current,
                "parent": None,
                "created": time.time(),
                "locked": True,
                "entries": {},
            }
        next_version = int(base.get("next_version", 1))
        for key in base["versions"]:
            next_version = max(next_version, int(key) + 1)
        for key in base["reclaimed"]:
            next_version = max(next_version, int(key) + 1)
        base["next_version"] = next_version
        return base

    def _persist(
        self,
        new_state: dict,
        fault_after: str | None = None,
    ) -> None:
        """Write the journal, then the state file; assign only on success."""
        new_state = copy.deepcopy(new_state)
        new_state["epoch"] = int(self._state.get("epoch", 0)) + 1
        new_state["updated_at"] = time.time()
        blob = self._dumps(new_state)
        if fault_after == "commit.after_body_before_commit":
            # The uploaded body is already stored but no version references
            # it; the batch must therefore be invisible after recovery.
            raise FaultInjected("simulated crash before the commit")
        if fault_after == "commit.torn_journal":
            self._atomic_write(self.journal_path, blob[: max(1, len(blob) // 2)])
            raise FaultInjected("simulated torn journal")
        self._atomic_write(self.journal_path, blob)
        if fault_after in ("commit.after_journal_before_state", "commit.torn_state"):
            if fault_after == "commit.torn_state":
                self._atomic_write(
                    self.state_path, blob[: max(1, len(blob) // 2)]
                )
            raise FaultInjected(
                "simulated crash between journal and state"
                if fault_after == "commit.after_journal_before_state"
                else "simulated torn state tail"
            )
        self._atomic_write(self.state_path, blob)
        self._state = new_state
        if fault_after == "commit.after_state":
            raise FaultInjected("simulated crash after state write")

    # ------------------------------------------------------------------
    # reference pinning
    # ------------------------------------------------------------------
    def _pin_add(self, keys: list[str]) -> None:
        with self._lock:
            for key in keys:
                self._refs[key] = self._refs.get(key, 0) + 1

    def _pin_remove(self, keys: list[str]) -> None:
        with self._lock:
            for key in keys:
                count = self._refs.get(key, 0) - 1
                if count <= 0:
                    self._refs.pop(key, None)
                else:
                    self._refs[key] = count

    def _ref_count(self, key: str) -> int:
        with self._lock:
            return self._refs.get(key, 0)

    def _pin(self, keys: list[str]):
        return _Pin(self, keys)

    def _pin_now(self, keys: list[str]):
        """Create an already-active pin while the store lock is held.

        Acting under the lock closes the window between checking that a
        version/artifact is live and registering the reference, so a
        concurrent compaction can never reclaim it in between.
        """
        pin = self._pin(keys)
        pin.__enter__()
        return pin

    def pin_capture(self, token: str):
        with self._lock:
            capture = self._state["captures"].get(token)
            if capture is None:
                raise NotFound(f"unknown capture token {token!r}")
            return self._pin_now([f"capture:{token}"])

    def pin_artifact(self, token: str):
        with self._lock:
            artifact = self._state["artifacts"].get(token)
            if artifact is None:
                raise NotFound(f"unknown artifact token {token!r}")
            return self._pin_now([f"artifact:{token}"])

    def pin_output(self, token: str):
        with self._lock:
            return self._pin_now([f"output:{token}"])

    def pin_version(self, version: int):
        with self._lock:
            self._require_live_version(version)
            return self._pin_now([f"version:{version}"])

    # ------------------------------------------------------------------
    # capture ingestion
    # ------------------------------------------------------------------
    def blob_path(self, sha256: str) -> str:
        return os.path.join(self.blob_dir, f"{sha256}.h2c")

    def capture_path(self, capture: dict) -> str:
        return self.blob_path(capture["sha256"])

    def open_spool(self, prefix: str) -> tuple[str, str]:
        """Reserve a spool file outside the swept temp area.

        Returns ``(name, path)``; the caller must :meth:`close_spool` it so
        compaction may later collect an abandoned file.
        """
        name = f"{prefix}-{uuid.uuid4().hex}"
        with self._spool_lock:
            self._spool_active[name] = time.time()
        return name, os.path.join(self.spool_dir, name)

    def close_spool(self, name: str) -> None:
        with self._spool_lock:
            self._spool_active.pop(name, None)

    def ingest_capture(
        self,
        temp_path: str,
        sha256: str,
        size_bytes: int,
        label: str,
        filename: str,
        result: parser_mod.ParseResult,
        fault_after: str | None = None,
    ) -> tuple[str, dict]:
        """Commit an uploaded/copied blob and register a persistent token."""
        blob = self.blob_path(sha256)
        if fault_after == "ingest.after_temp":
            # The body already sits in the temp area but is not committed and
            # no capture record exists; recovery must sweep it.
            leftover = os.path.join(self.tmp_dir, f"uncommitted-{uuid.uuid4().hex}.tmp")
            with open(temp_path, "rb") as src, open(leftover, "wb") as dst:
                while True:
                    chunk = src.read(READ_CHUNK)
                    if not chunk:
                        break
                    dst.write(chunk)
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise FaultInjected("simulated uncommitted body")
        if os.path.exists(blob):
            try:
                os.unlink(temp_path)
            except OSError:
                pass
        else:
            os.replace(temp_path, blob)
            self._fsync_dir(self.blob_dir)
        n = len(result.streams)
        streams: dict[str, dict] = {}
        for sid, stream in result.streams.items():
            data = stream.as_dict()
            streams[str(sid)] = data
        token = uuid.uuid4().hex
        record = {
            "token": token,
            "sha256": sha256,
            "size_bytes": size_bytes,
            "filename": filename,
            "label": label,
            "valid": not result.violations,
            "violation_count": len(result.violations),
            "stream_count": n,
            "created": time.time(),
            "streams": streams,
        }
        with self._lock:
            state = copy.deepcopy(self._state)
            state["captures"][token] = record
            state["current_capture"] = {"token": token, "label": label}
            self._persist(state)
        return token, record

    def register_existing_capture(
        self,
        path: str,
        label: str,
        result: parser_mod.ParseResult,
        fault_after: str | None = None,
    ) -> tuple[str, dict]:
        """Copy an on-disk capture into the content-addressed blob store."""
        digest = hashlib.sha256()
        size = 0
        name, tmp = self.open_spool("ingest")
        try:
            with open(path, "rb") as src, open(tmp, "wb") as dst:
                while True:
                    chunk = src.read(READ_CHUNK)
                    if not chunk:
                        break
                    digest.update(chunk)
                    dst.write(chunk)
                    size += len(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            return self.ingest_capture(
                tmp,
                digest.hexdigest(),
                size,
                label,
                os.path.basename(path),
                result,
                fault_after=fault_after,
            )
        finally:
            self.close_spool(name)
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def capture(self, token: str) -> dict:
        with self._lock:
            capture = self._state["captures"].get(token)
            if capture is None:
                raise NotFound(f"unknown capture token {token!r}")
            return copy.deepcopy(capture)

    def current_capture(self) -> dict | None:
        with self._lock:
            return copy.deepcopy(self._state.get("current_capture"))

    # ------------------------------------------------------------------
    # versions
    # ------------------------------------------------------------------
    def _require_live_version(self, version: int) -> dict:
        key = str(version)
        if key in self._state.get("reclaimed", {}):
            raise Gone(f"version {version} has been reclaimed by compaction")
        record = self._state["versions"].get(key)
        if record is None:
            raise NotFound(f"unknown version {version}")
        return record

    @staticmethod
    def _entry_from_capture(capture: dict, stream_id: int) -> dict:
        stream = capture["streams"].get(str(stream_id))
        if stream is None:
            raise Rejected(
                f"stream {stream_id} does not exist in capture {capture['token']}"
            )
        if not stream_id & 1:
            raise Rejected(f"stream {stream_id} is even; only odd streams may be bound")
        return {
            "name": None,
            "capture_token": capture["token"],
            "sha256": capture["sha256"],
            "stream_id": stream_id,
            "headers": [list(h) for h in stream.get("headers", [])],
            "trailers": [list(h) for h in stream.get("trailers", [])],
            "state": stream.get("state"),
            "end_reason": stream.get("end_reason"),
            "rst_code": stream.get("rst_code"),
            "data_length": stream.get("data_length", 0),
            "data_sha256": stream.get("data_sha256"),
            "frame_count": stream.get("frame_count", 0),
            "opened_frame": stream.get("opened_frame"),
        }

    def commit(
        self,
        request_no: str,
        expected_version: int | None,
        puts: list[dict],
        deletes: list[str],
        fault_after: str | None = None,
    ) -> dict:
        """Atomically add/update and delete entries, advancing the version.

        ``puts`` items are ``{"name", "capture_token", "stream"}``.  The
        whole batch is validated first: a single unknown capture/name, an
        even or missing stream, a violating capture or a version/idempotency
        mismatch rejects everything and leaves the current state untouched.
        """
        canonical = self._canonical_request(request_no, expected_version, puts, deletes)
        params_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with self._lock:
            state = self._state
            prior = state["requests"].get(str(request_no))
            if prior is not None:
                if prior.get("params_hash") != params_hash:
                    raise Conflict(
                        f"request_no {request_no!r} was already used with different "
                        "parameters; the existing result is unchanged"
                    )
                result = copy.deepcopy(prior["result"])
                result["idempotent"] = True
                result["replayed"] = True
                return result

            current = state["current_version"]
            if expected_version is not None and expected_version != current:
                raise Conflict(
                    f"expected version {expected_version} does not match current "
                    f"version {current}; no entries were changed"
                )

            entries = copy.deepcopy(state["versions"][str(current)]["entries"])
            seen: set[str] = set()
            normalized_puts: list[dict] = []
            for item in puts:
                name = item["name"]
                if name in seen:
                    raise Rejected(f"duplicate entry name {name!r} in the same batch")
                seen.add(name)
                token = item["capture_token"]
                capture = state["captures"].get(token)
                if capture is None:
                    raise Rejected(f"unknown capture token {token!r}")
                if not capture.get("valid"):
                    raise Rejected(
                        f"capture {token!r} has "
                        f"{capture.get('violation_count', 0)} violation(s); only "
                        "zero-violation captures may be bound"
                    )
                if not os.path.exists(self.capture_path(capture)):
                    raise Rejected(f"capture {token!r} blob is missing")
                entry = self._entry_from_capture(capture, item["stream"])
                entry["name"] = name
                entries[name] = entry
                normalized_puts.append(
                    {"name": name, "capture_token": token, "stream": item["stream"]}
                )
            normalized_deletes: list[str] = []
            for name in deletes:
                if name not in entries:
                    raise Rejected(f"unknown entry name {name!r} cannot be deleted")
                del entries[name]
                normalized_deletes.append(name)

            if not normalized_puts and not normalized_deletes:
                raise Rejected("the batch contains no add/update/delete operations")

            new_version = int(state["next_version"])
            new_state = copy.deepcopy(state)
            new_state["versions"][str(new_version)] = {
                "version": new_version,
                "parent": current,
                "created": time.time(),
                "locked": False,
                "entries": entries,
            }
            new_state["current_version"] = new_version
            new_state["next_version"] = new_version + 1
            result = {
                "request_no": str(request_no),
                "version": new_version,
                "previous_version": current,
                "current_version": new_version,
                "entry_count": len(entries),
                "put": sorted(normalized_puts, key=lambda i: i["name"]),
                "delete": sorted(normalized_deletes),
                "idempotent": False,
            }
            new_state["requests"][str(request_no)] = {
                "request_no": str(request_no),
                "params_hash": params_hash,
                "canonical": canonical,
                "version": new_version,
                "created": time.time(),
                "result": result,
            }
            self._persist(new_state, fault_after=fault_after)
            return result

    @staticmethod
    def _canonical_request(
        request_no: str,
        expected_version: int | None,
        puts: list[dict],
        deletes: list[str],
    ) -> str:
        payload = {
            "request_no": str(request_no),
            "expected_version": expected_version,
            "put": sorted(
                (
                    {
                        "name": item["name"],
                        "capture_token": item["capture_token"],
                        "stream": item["stream"],
                    }
                    for item in puts
                ),
                key=lambda item: (item["name"], item["capture_token"], item["stream"]),
            ),
            "delete": sorted(deletes),
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False)

    def set_snapshot(self, version: int, locked: bool) -> dict:
        with self._lock:
            record = self._require_live_version(version)
            if bool(record.get("locked")) == bool(locked):
                return {
                    "version": version,
                    "locked": bool(locked),
                    "idempotent": True,
                    "current_version": self._state["current_version"],
                }
            new_state = copy.deepcopy(self._state)
            new_state["versions"][str(version)]["locked"] = bool(locked)
            self._persist(new_state)
            return {
                "version": version,
                "locked": bool(locked),
                "idempotent": False,
                "current_version": new_state["current_version"],
            }

    def version_summary(self, version: int | None = None) -> dict:
        with self._lock:
            if version is None:
                version = self._state["current_version"]
            record = self._require_live_version(int(version))
            entries = []
            for name in sorted(record["entries"]):
                entry = record["entries"][name]
                entries.append(copy.deepcopy(entry))
            return {
                "version": int(version),
                "current": int(version) == self._state["current_version"],
                "locked": bool(record.get("locked")),
                "parent": record.get("parent"),
                "created": record.get("created"),
                "entry_count": len(entries),
                "entries": entries,
                "reclaimed": False,
            }

    def list_versions(self) -> dict:
        with self._lock:
            live = [
                {
                    "version": int(key),
                    "locked": bool(record.get("locked")),
                    "entry_count": len(record.get("entries", {})),
                    "parent": record.get("parent"),
                    "created": record.get("created"),
                    "current": int(key) == self._state["current_version"],
                }
                for key, record in self._state["versions"].items()
            ]
            live.sort(key=lambda item: item["version"])
            return {
                "current": self._state["current_version"],
                "versions": live,
                "reclaimed": sorted(int(v) for v in self._state["reclaimed"]),
                "epoch": self._state["epoch"],
            }

    def pin_version_entries(self, version: int | None = None):
        """Pin a live version and its captures; return metadata copy."""
        with self._lock:
            if version is None:
                version = self._state["current_version"]
            version = int(version)
            record = self._require_live_version(version)
            keys = [f"version:{version}"]
            for entry in record["entries"].values():
                token = entry.get("capture_token")
                if token:
                    keys.append(f"capture:{token}")
            pin = self._pin_now(keys)
            entries = copy.deepcopy(record["entries"])
        return pin, version, entries

    # ------------------------------------------------------------------
    # artifacts
    # ------------------------------------------------------------------
    def register_artifact(
        self, token: str, kind: str, path: str, version: int | None, info: dict
    ) -> dict:
        record = {
            "token": token,
            "kind": kind,
            "filename": f"{token}.h2c",
            "version": version,
            "size_bytes": os.path.getsize(path) if os.path.exists(path) else 0,
            "created": time.time(),
            "info": info,
        }
        with self._lock:
            state = copy.deepcopy(self._state)
            state["artifacts"][token] = record
            self._persist(state)
        return record

    def artifact(self, token: str) -> dict:
        with self._lock:
            record = self._state["artifacts"].get(token)
            if record is None:
                raise NotFound(f"unknown artifact token {token!r}")
            return copy.deepcopy(record)

    def artifact_path(self, record: dict) -> str:
        return os.path.join(self.export_dir, record["filename"])

    # ------------------------------------------------------------------
    # recovery / garbage collection
    # ------------------------------------------------------------------
    def recover(self) -> dict:
        with self._lock:
            state, journal_applied = self._select_state()
            state = self._normalize(state)
            previous_epoch = self._state.get("epoch", 0) if self._state else 0
            self._state = state
            blob = self._dumps(state)
            self._atomic_write(self.state_path, blob)
            self._atomic_write(self.journal_path, blob)
            report = self._gc_locked(state, remove_uploads=True)
            report.update(
                {
                    "epoch": state["epoch"],
                    "journal_applied": journal_applied,
                    "epoch_changed": state["epoch"] != previous_epoch,
                    "current_version": state["current_version"],
                }
            )
            self.last_recovery = report
            return report

    def _gc_locked(self, state: dict, remove_uploads: bool) -> dict:
        keep_blobs: set[str] = set()
        keep_captures: set[str] = set()
        for record in state["versions"].values():
            for entry in record.get("entries", {}).values():
                keep_blobs.add(entry.get("sha256"))
                token = entry.get("capture_token")
                if token:
                    keep_captures.add(token)
        active = state.get("current_capture") or {}
        if active.get("token"):
            keep_captures.add(active["token"])
        for key in self._refs:
            if key.startswith("capture:") and self._refs[key] > 0:
                keep_captures.add(key.split(":", 1)[1])
        for token in keep_captures:
            capture = state["captures"].get(token)
            if capture:
                keep_blobs.add(capture.get("sha256"))
        keep_blobs.discard(None)
        keep_files = {
            record["filename"]
            for record in state.get("artifacts", {}).values()
            if record.get("filename")
        }
        return self._sweep(keep_blobs, keep_files, remove_uploads)

    def _sweep(
        self, keep_blobs: set[str], keep_files: set[str], remove_uploads: bool
    ) -> dict:
        removed = {"tmp": 0, "blobs": 0, "exports": 0, "uploads": 0}
        for name in os.listdir(self.tmp_dir):
            path = os.path.join(self.tmp_dir, name)
            if os.path.isfile(path):
                try:
                    os.unlink(path)
                    removed["tmp"] += 1
                except OSError:
                    pass
        with self._spool_lock:
            active_spool = set(self._spool_active)
        for name in os.listdir(self.spool_dir):
            if name in active_spool:
                continue  # an upload/ingest still writing this spool file
            path = os.path.join(self.spool_dir, name)
            if os.path.isfile(path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
        for name in os.listdir(self.blob_dir):
            if not name.endswith(".h2c"):
                continue
            if name[: -len(".h2c")] in keep_blobs:
                continue
            try:
                os.unlink(os.path.join(self.blob_dir, name))
                removed["blobs"] += 1
            except OSError:
                pass
        for name in os.listdir(self.export_dir):
            if name in keep_files:
                continue
            path = os.path.join(self.export_dir, name)
            if not os.path.isfile(path):
                continue
            try:
                os.unlink(path)
                removed["exports"] += 1
            except OSError:
                pass
        if remove_uploads:
            for name in os.listdir(self.upload_dir):
                path = os.path.join(self.upload_dir, name)
                if not os.path.isfile(path):
                    continue
                try:
                    os.unlink(path)
                    removed["uploads"] += 1
                except OSError:
                    pass
        return removed

    def compact(self, fault_after: str | None = None) -> dict:
        """Reclaim old, unlocked, unreferenced versions and idle data.

        The newest baseline (current version), locked snapshots and anything
        pinned by an in-flight commit/merge/download are retained.  Files are
        unlinked only after the pruned state has been persisted, so a hard
        stop leaves residue that :meth:`recover` removes again.
        """
        with self._lock:
            state = copy.deepcopy(self._state)
            current = state["current_version"]
            keep_versions: set[str] = set()
            reclaim: list[int] = []
            for key, record in state["versions"].items():
                version = int(key)
                if (
                    version == current
                    or record.get("locked")
                    or self._refs.get(f"version:{version}", 0) > 0
                ):
                    keep_versions.add(key)
                else:
                    reclaim.append(version)
            keep_captures: set[str] = set()
            for key in keep_versions:
                for entry in state["versions"][key].get("entries", {}).values():
                    token = entry.get("capture_token")
                    if token:
                        keep_captures.add(token)
            previous = self._state.get("current_capture") or {}
            if previous.get("token"):
                # The capture currently open in the workbench is still
                # referenced by the UI even after a version supersedes it.
                keep_captures.add(previous["token"])
            for key in self._refs:
                if key.startswith("capture:") and self._refs[key] > 0:
                    keep_captures.add(key.split(":", 1)[1])
            active = state.get("current_capture") or {}
            if active.get("token"):
                keep_captures.add(active["token"])
            keep_blobs: set[str] = set()
            for token in keep_captures:
                capture = state["captures"].get(token)
                if capture:
                    keep_blobs.add(capture.get("sha256"))
            for key in keep_versions:
                for entry in state["versions"][key].get("entries", {}).values():
                    keep_blobs.add(entry.get("sha256"))
            keep_blobs.discard(None)
            keep_artifacts: dict[str, dict] = {}
            pins_snapshot = dict(self._refs)
            for token, record in state.get("artifacts", {}).items():
                if pins_snapshot.get(f"artifact:{token}", 0) > 0:
                    keep_artifacts[token] = record
            for key in pins_snapshot:
                if key.startswith("output:") and pins_snapshot[key] > 0:
                    # A merge still writing its output: keep the file but no
                    # state record exists yet.
                    keep_artifacts.setdefault(
                        key.split(":", 1)[1],
                        {"token": key.split(":", 1)[1], "filename": f"{key.split(':', 1)[1]}.h2c"},
                    )
            now = time.time()
            for version in reclaim:
                state["versions"].pop(str(version), None)
                state["reclaimed"][str(version)] = {
                    "version": version,
                    "reclaimed_at": now,
                }
            state["captures"] = {
                token: record
                for token, record in state["captures"].items()
                if token in keep_captures
            }
            state["artifacts"] = keep_artifacts
            self._persist(state)
            keep_files = {
                record["filename"]
                for record in keep_artifacts.values()
                if record.get("filename")
            }
            report = {
                "reclaimed_versions": sorted(reclaim),
                "kept_versions": sorted(int(v) for v in keep_versions),
                "kept_captures": len(keep_captures),
                "kept_artifacts": len(keep_artifacts),
                "current_version": state["current_version"],
            }
        if fault_after == "compact.after_state_before_unlink":
            raise FaultInjected("simulated hard stop before unlink")
        removed = self._sweep(keep_blobs, keep_files, remove_uploads=True)
        report["removed"] = removed
        report["disk_bytes"] = self.disk_usage()
        return report

    def sweep_residue(self) -> dict:
        """Remove temp/export residue without touching any state record."""
        with self._lock:
            keep_blobs: set[str] = set()
            for capture in self._state["captures"].values():
                keep_blobs.add(capture.get("sha256"))
            for record in self._state["versions"].values():
                for entry in record.get("entries", {}).values():
                    keep_blobs.add(entry.get("sha256"))
            keep_blobs.discard(None)
            keep_files = {
                record["filename"]
                for record in self._state.get("artifacts", {}).values()
                if record.get("filename")
            }
            return self._sweep(keep_blobs, keep_files, remove_uploads=True)

    def disk_usage(self) -> int:
        total = 0
        for base in (self.blob_dir, self.export_dir, self.tmp_dir):
            try:
                for name in os.listdir(base):
                    path = os.path.join(base, name)
                    try:
                        total += os.path.getsize(path)
                    except OSError:
                        pass
            except OSError:
                pass
        for name in ("state.json", "state.journal"):
            try:
                total += os.path.getsize(os.path.join(self.root, name))
            except OSError:
                pass
        return total

    # ------------------------------------------------------------------
    # legacy export support
    # ------------------------------------------------------------------
    def source_for_export(self, token: str):
        """Pin a capture and return its path plus the pin manager."""
        with self._lock:
            capture = self._state["captures"].get(token)
            if capture is None:
                raise NotFound("valid source_token is required")
            pin = self._pin_now([f"capture:{token}"])
            path = self.capture_path(capture)
            exists = os.path.exists(path)
        if not exists:
            pin.__exit__(None, None, None)
            raise Conflict("source capture no longer exists")
        return path, pin


class _Pin:
    def __init__(self, store: Store, keys: list[str]) -> None:
        self.store = store
        self.keys = keys
        self.active = False

    def __enter__(self):
        if not self.active:
            self.store._pin_add(self.keys)
            self.active = True
        return self

    def __exit__(self, *exc) -> None:
        if self.active:
            self.active = False
            self.store._pin_remove(self.keys)
