"""HTTP workbench server (Python standard library only).

Legacy capture endpoints
------------------------
``GET  /``                        single-page workbench UI
``GET  /api/health``              liveness probe; never mutates state
``GET  /api/samples``             list bundled legal/violation samples
``POST /api/analyze``             streaming multipart upload of a .h2c capture
``POST /api/analyze/sample``      analyze a bundled sample by name
``POST /api/export``              build a streamed reproduction set
``POST /api/reimport``            re-parse an exported file and compare
``GET  /api/download/<token>``    stream a produced .h2c file
``GET  /api/state``               current workbench state (idempotent)

Versioned regression sets
-------------------------
``GET  /api/versions``                    list live and reclaimed versions
``GET  /api/versions/<v>``                summary of a live version (410 if reclaimed)
``POST /api/captures/commit``             atomic batch add/update/delete + version bump
``POST /api/versions/<v>/snapshot``       lock/unlock a snapshot
``POST /api/versions/<v>/merge``          seal a version into one .h2c and re-import
``POST /api/compact``                     reclaim old versions and idle data
``POST /api/recover``                     re-run crash recovery (idempotent)

Uploaded bytes are treated as untrusted and are streamed to an isolated
temporary file before parsing; request bodies are never buffered whole.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import exporter as exporter_mod
from . import frames as fr
from . import merger
from . import parser as parser_mod
from . import samples
from . import store as store_mod

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
MAX_UPLOAD_BYTES = 256 * 1024 * 1024
CHUNK = 64 * 1024
FAULTS = {
    "ingest.after_temp",
    "commit.torn_journal",
    "commit.after_journal_before_state",
    "commit.torn_state",
    "commit.after_state",
    "commit.after_body_before_commit",
    "compact.after_state_before_unlink",
}

_lock = threading.Lock()
_spool_handoff: dict[str, bool] = {}
_store: store_mod.Store | None = None
_store_root: str | None = None
_current: dict | None = None  # last analyzed capture descriptor (compat)


def data_root() -> str:
    return os.path.abspath(
        os.environ.get("H2C_DATA_DIR", os.path.join(BASE_DIR, "data"))
    )


def configure(root: str | None = None) -> store_mod.Store:
    """(Re)create the process-wide store for ``root`` (or H2C_DATA_DIR)."""
    global _store, _store_root, _current
    root = os.path.abspath(root or data_root())
    with _lock:
        _store = store_mod.Store(root)
        _store_root = root
        _current = _store.current_capture()
        return _store


def get_store() -> store_mod.Store:
    global _store, _store_root, _current
    with _lock:
        current_root = data_root()
        if _store is None or _store_root != current_root:
            _store = store_mod.Store(current_root)
            _store_root = current_root
            _current = _store.current_capture()
        return _store


class HttpError(Exception):
    def __init__(self, status: int, message: str, **extra) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra


def _json_response(handler: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _safe_join(directory: str, name: str) -> str:
    candidate = os.path.abspath(os.path.join(directory, name))
    if not candidate.startswith(os.path.abspath(directory) + os.sep):
        raise HttpError(HTTPStatus.BAD_REQUEST, "illegal path component")
    return candidate


def _drain(handler: BaseHTTPRequestHandler, length: int, sink_path: str) -> int:
    """Copy exactly ``length`` request bytes to ``sink_path`` in chunks."""
    written = 0
    with open(sink_path, "wb") as out:
        while written < length:
            chunk = handler.rfile.read(min(CHUNK, length - written))
            if not chunk:
                raise HttpError(HTTPStatus.BAD_REQUEST, "request body truncated")
            out.write(chunk)
            written += len(chunk)
        out.flush()
        os.fsync(out.fileno())
    return written


class _BoundaryScanner:
    """Incremental marker search over a file, bounded by the marker length."""

    def __init__(self, fh) -> None:
        self.fh = fh
        self.buf = bytearray()
        self.eof = False

    def _fill(self) -> bool:
        chunk = self.fh.read(CHUNK)
        if not chunk:
            self.eof = True
            return False
        self.buf.extend(chunk)
        return True

    def read_until(self, marker: bytes, sink=None) -> tuple[bool, bytes]:
        keep = max(0, len(marker) - 1)
        collected = bytearray()
        while True:
            index = self.buf.find(marker)
            if index >= 0:
                piece = bytes(self.buf[:index])
                del self.buf[: index + len(marker)]
                if sink is not None:
                    sink(piece)
                    return True, b""
                collected.extend(piece)
                return True, bytes(collected)
            if len(self.buf) > keep:
                cut = len(self.buf) - keep
                piece = bytes(self.buf[:cut])
                del self.buf[:cut]
                if sink is not None:
                    sink(piece)
                else:
                    collected.extend(piece)
            if not self._fill():
                rest = bytes(self.buf)
                self.buf.clear()
                if sink is not None:
                    sink(rest)
                    return False, b""
                collected.extend(rest)
                return False, bytes(collected)


def _stream_multipart(
    handler: BaseHTTPRequestHandler, length: int, content_type: str
) -> tuple[str, str, int, str, str]:
    """Stream a multipart body to disk.

    Returns ``(path, filename, size, sha256, spool_name)``.  The caller owns
    the spool registration and must call ``store.close_spool`` when it has
    finished ingesting the file.
    """
    match = re.search(r'boundary=("?)([^";]+)\1', content_type)
    if not match:
        raise HttpError(HTTPStatus.BAD_REQUEST, "missing multipart boundary")
    boundary = b"--" + match.group(2).encode()
    store = get_store()
    raw_name, raw_path = store.open_spool("body")
    out_name, out_path = store.open_spool("upload")
    _spool_handoff.pop(out_name, None)
    try:
        _drain(handler, length, raw_path)
        digest = hashlib.sha256()
        size = 0
        with open(raw_path, "rb") as src, open(out_path, "wb") as dst:
            scanner = _BoundaryScanner(src)
            found, _ = scanner.read_until(boundary)
            while found:
                line_found, line = scanner.read_until(b"\r\n")
                if not line_found:
                    break
                if line.strip() == b"--":
                    break
                header_found, header_blob = scanner.read_until(b"\r\n\r\n")
                if not header_found:
                    break
                filename = b"upload.h2c"
                name_match = re.search(rb'filename="([^"]+)"', header_blob)
                if name_match:
                    filename = name_match.group(1)
                is_file = b'name="file"' in header_blob

                def sink(piece: bytes) -> None:
                    nonlocal size
                    if not is_file:
                        return
                    dst.write(piece)
                    digest.update(piece)
                    size += len(piece)

                found, _ = scanner.read_until(b"\r\n" + boundary, sink=sink)
                if is_file:
                    _spool_handoff[out_name] = True
                    return (
                        out_path,
                        os.path.basename(filename.decode("utf-8", "replace")),
                        size,
                        digest.hexdigest(),
                        out_name,
                    )
        raise HttpError(HTTPStatus.BAD_REQUEST, "multipart file part not found")
    finally:
        store.close_spool(raw_name)
        try:
            os.unlink(raw_path)
        except OSError:
            pass
        if not _spool_handoff.get(out_name, False):
            # The multipart parse failed: nobody will ingest this file.
            store.close_spool(out_name)
            try:
                os.unlink(out_path)
            except OSError:
                pass


def _register_analysis(path: str, label: str, filename: str):
    """Analyze a capture, persist it in the store, and set it current."""
    global _current
    result = parser_mod.analyze(path)
    store = get_store()
    token, capture = store.register_existing_capture(path, label, result)
    with _lock:
        _current = {"token": token, "label": label, "path": None}
    payload = result.as_dict()
    payload["source_token"] = token
    payload["capture"] = {
        "token": token,
        "label": label,
        "sha256": capture["sha256"],
        "valid": capture["valid"],
        "size_bytes": capture["size_bytes"],
    }
    return payload


def _require_int(payload: dict, key: str, low: int, high: int) -> int:
    if key not in payload:
        raise HttpError(HTTPStatus.BAD_REQUEST, f"missing parameter {key}")
    try:
        value = int(payload[key])
    except (TypeError, ValueError):
        raise HttpError(HTTPStatus.BAD_REQUEST, f"{key} must be an integer")
    if not low <= value <= high:
        raise HttpError(HTTPStatus.BAD_REQUEST, f"{key} must be within {low}..{high}")
    return value


def _fault(payload: dict) -> str | None:
    fault = payload.get("fault")
    if fault is None:
        return None
    if fault not in FAULTS:
        raise HttpError(HTTPStatus.BAD_REQUEST, f"unknown fault {fault!r}")
    return fault


def _parse_version(raw: str, store: store_mod.Store) -> int:
    if raw in ("current", "latest"):
        return store.list_versions()["current"]
    if not re.fullmatch(r"\d+", raw or ""):
        raise HttpError(HTTPStatus.BAD_REQUEST, "version must be a non-negative integer")
    return int(raw)


class Handler(BaseHTTPRequestHandler):
    server_version = "h2c-workbench/2.0"

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("H2C_ACCESS_LOG"):
            super().log_message(fmt, *args)

    def _send_static(self, rel_path: str, content_type: str) -> None:
        try:
            path = _safe_join(STATIC_DIR, rel_path)
            with open(path, "rb") as fh:
                body = fh.read()
        except (OSError, HttpError):
            _json_response(self, HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ------------------------------------------------------------------
    # GET
    # ------------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        route = self.path.split("?", 1)[0]
        try:
            store = get_store()
            if route in ("/", "/index.html"):
                self._send_static("index.html", "text/html; charset=utf-8")
                return
            if route == "/api/health":
                with _lock:
                    current = _current["label"] if _current else None
                _json_response(
                    self,
                    HTTPStatus.OK,
                    {"status": "alive", "current_capture": current},
                )
                return
            if route == "/api/state":
                versions = store.list_versions()
                with _lock:
                    _json_response(
                        self,
                        HTTPStatus.OK,
                        {
                            "current": _current,
                            "versions": versions,
                            "recovery": store.last_recovery,
                        },
                    )
                return
            if route == "/api/versions":
                _json_response(self, HTTPStatus.OK, store.list_versions())
                return
            version_route = re.fullmatch(r"/api/versions/([^/]+)", route)
            if version_route:
                version = _parse_version(version_route.group(1), store)
                _json_response(
                    self, HTTPStatus.OK, store.version_summary(version)
                )
                return
            if route == "/api/samples":
                sample_paths = samples.materialize(
                    os.path.join(store.root, "samples")
                )
                payload = [
                    {
                        "name": name,
                        "label": samples.SAMPLE_META[name][0],
                        "legal": samples.SAMPLE_META[name][1],
                        "size_bytes": os.path.getsize(path),
                    }
                    for name, path in sorted(sample_paths.items())
                ]
                _json_response(self, HTTPStatus.OK, {"samples": payload})
                return
            download = re.fullmatch(r"/api/download/([A-Za-z0-9._-]+)", route)
            if download:
                self._send_download(store, download.group(1))
                return
            _json_response(self, HTTPStatus.NOT_FOUND, {"error": "unknown route"})
        except store_mod.StoreError as exc:
            _json_response(self, exc.status, {"error": str(exc)})
        except Exception as exc:  # keep the service alive
            _json_response(
                self,
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"internal error: {type(exc).__name__}: {exc}"},
            )

    def _send_download(self, store: store_mod.Store, token: str) -> None:
        try:
            artifact = store.artifact(token)
            pin = store.pin_artifact(token)
        except store_mod.NotFound:
            _json_response(self, HTTPStatus.NOT_FOUND, {"error": "unknown token"})
            return
        with pin:
            path = store.artifact_path(artifact)
            try:
                fh = open(path, "rb")
            except OSError:
                _json_response(
                    self, HTTPStatus.GONE, {"error": "artifact was reclaimed"}
                )
                return
            with fh:
                size = os.fstat(fh.fileno()).st_size
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{os.path.basename(path)}"',
                )
                self.send_header("Content-Length", str(size))
                self.end_headers()
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    self.wfile.write(chunk)

    # ------------------------------------------------------------------
    # POST
    # ------------------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        route = self.path.split("?", 1)[0]
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > MAX_UPLOAD_BYTES + 65536:
                raise HttpError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
            if route == "/api/analyze":
                fault = None
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                for pair in query.split("&"):
                    key, _, value = pair.partition("=")
                    if key == "fault" and value:
                        if value not in FAULTS:
                            raise HttpError(
                                HTTPStatus.BAD_REQUEST,
                                f"unknown fault {value!r}",
                            )
                        fault = value
                self._handle_upload(length, fault)
                return
            raw = self.rfile.read(length) if length else b""
            try:
                payload = json.loads(raw.decode("utf-8")) if raw else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise HttpError(HTTPStatus.BAD_REQUEST, "invalid JSON body")
            if not isinstance(payload, dict):
                raise HttpError(HTTPStatus.BAD_REQUEST, "JSON body must be an object")
            store = get_store()
            if route == "/api/analyze/sample":
                self._handle_sample(payload, store)
                return
            if route == "/api/export":
                self._handle_export(payload, store)
                return
            if route == "/api/reimport":
                self._handle_reimport(payload, store)
                return
            if route == "/api/captures/commit":
                self._handle_commit(payload, store)
                return
            if route == "/api/compact":
                self._handle_compact(payload, store)
                return
            if route == "/api/recover":
                self._handle_recover(store)
                return
            snapshot = re.fullmatch(r"/api/versions/([^/]+)/snapshot", route)
            if snapshot:
                self._handle_snapshot(payload, store, snapshot.group(1))
                return
            merge = re.fullmatch(r"/api/versions/([^/]+)/merge", route)
            if merge:
                self._handle_merge(payload, store, merge.group(1))
                return
            _json_response(self, HTTPStatus.NOT_FOUND, {"error": "unknown route"})
        except HttpError as exc:
            body = {"error": exc.message}
            body.update(exc.extra)
            _json_response(self, exc.status, body)
        except store_mod.StoreError as exc:
            _json_response(self, exc.status, {"error": str(exc)})
        except store_mod.FaultInjected as exc:
            _json_response(
                self,
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"simulated crash: {exc}", "fault_injected": True},
            )
        except Exception as exc:
            _json_response(
                self,
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"internal error: {type(exc).__name__}: {exc}"},
            )

    def _handle_upload(self, length: int, fault: str | None = None) -> None:
        store = get_store()
        path, filename, size, sha, spool_name = _stream_multipart(
            self, length, self.headers.get("Content-Type", "")
        )
        try:
            if size > MAX_UPLOAD_BYTES:
                os.unlink(path)
                raise HttpError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    f"upload exceeds {MAX_UPLOAD_BYTES} bytes",
                )
            result = parser_mod.analyze(path)
            token, capture = store.ingest_capture(
                path, sha, size, filename, filename, result, fault_after=fault
            )
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        finally:
            store.close_spool(spool_name)
            _spool_handoff.pop(spool_name, None)
        global _current
        with _lock:
            _current = {"token": token, "label": filename, "path": None}
        payload = result.as_dict()
        payload["source_token"] = token
        payload["capture"] = {
            "token": token,
            "label": filename,
            "sha256": capture["sha256"],
            "valid": capture["valid"],
            "size_bytes": capture["size_bytes"],
        }
        _json_response(self, HTTPStatus.OK, payload)

    def _handle_sample(self, payload: dict, store: store_mod.Store) -> None:
        name = payload.get("name", "")
        if name not in samples.SAMPLE_BUILDERS:
            raise HttpError(HTTPStatus.BAD_REQUEST, "unknown sample name")
        sample_paths = samples.materialize(os.path.join(store.root, "samples"))
        _json_response(
            self,
            HTTPStatus.OK,
            _register_analysis(sample_paths[name], f"sample:{name}", f"{name}.h2c"),
        )

    def _handle_commit(self, payload: dict, store: store_mod.Store) -> None:
        request_no = payload.get("request_no")
        if not isinstance(request_no, str) or not request_no.strip():
            raise HttpError(HTTPStatus.BAD_REQUEST, "request_no must be a non-empty string")
        if len(request_no) > 256:
            raise HttpError(HTTPStatus.BAD_REQUEST, "request_no is too long")
        expected = payload.get("expected_version")
        if expected is not None:
            if isinstance(expected, bool) or not isinstance(expected, int) or expected < 0:
                raise HttpError(
                    HTTPStatus.BAD_REQUEST,
                    "expected_version must be a non-negative integer",
                )
        raw_puts = payload.get("put", [])
        raw_deletes = payload.get("delete", [])
        if not isinstance(raw_puts, list) or not isinstance(raw_deletes, list):
            raise HttpError(
                HTTPStatus.BAD_REQUEST, "put and delete must be lists"
            )
        puts = []
        for item in raw_puts:
            if not isinstance(item, dict):
                raise HttpError(HTTPStatus.BAD_REQUEST, "put items must be objects")
            name = item.get("name")
            token = item.get("capture_token")
            stream = item.get("stream")
            if not isinstance(name, str) or not name or len(name) > 200:
                raise HttpError(
                    HTTPStatus.BAD_REQUEST, "entry name must be a non-empty string"
                )
            if not isinstance(token, str) or not token:
                raise HttpError(
                    HTTPStatus.BAD_REQUEST, "capture_token must be a string"
                )
            if isinstance(stream, bool) or not isinstance(stream, int):
                raise HttpError(HTTPStatus.BAD_REQUEST, "stream must be an integer")
            puts.append({"name": name, "capture_token": token, "stream": stream})
        deletes = []
        for name in raw_deletes:
            if not isinstance(name, str) or not name:
                raise HttpError(
                    HTTPStatus.BAD_REQUEST, "delete names must be non-empty strings"
                )
            deletes.append(name)
        result = store.commit(
            request_no, expected, puts, deletes, fault_after=_fault(payload)
        )
        _json_response(self, HTTPStatus.OK, result)

    def _handle_snapshot(
        self, payload: dict, store: store_mod.Store, raw_version: str
    ) -> None:
        version = _parse_version(raw_version, store)
        locked = payload.get("locked")
        if not isinstance(locked, bool):
            raise HttpError(HTTPStatus.BAD_REQUEST, "locked must be a boolean")
        _json_response(self, HTTPStatus.OK, store.set_snapshot(version, locked))

    def _handle_merge(
        self, payload: dict, store: store_mod.Store, raw_version: str
    ) -> None:
        version = _parse_version(raw_version, store)
        table_size = _require_int(payload, "table_size", 0, fr.MAX_USER_TABLE_SIZE)
        frame_cap = _require_int(
            payload, "frame_cap", 16384, fr.MAX_USER_FRAME_SIZE
        )
        token = uuid.uuid4().hex
        output = os.path.join(store.export_dir, f"{token}.h2c")
        pin = store.pin_output(token)
        with pin:
            try:
                merged = merger.build_merged(
                    store, version, output, table_size, frame_cap
                )
            except exporter_mod.ExportRejected as exc:
                try:
                    os.unlink(output)
                except OSError:
                    pass
                raise HttpError(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc))
            except Exception:
                try:
                    os.unlink(output)
                except OSError:
                    pass
                raise
            info = dict(merged["merge"])
            info["download_token"] = token
            store.register_artifact(
                token, "merge", output, version, merged["merge"]
            )
        _json_response(
            self,
            HTTPStatus.OK,
            {
                "merge": info,
                "verify": merged["verify"],
                "download_token": token,
                "version": version,
            },
        )

    def _handle_compact(self, payload: dict, store: store_mod.Store) -> None:
        report = store.compact(fault_after=_fault(payload))
        _json_response(self, HTTPStatus.OK, report)

    def _handle_recover(self, store: store_mod.Store) -> None:
        _json_response(self, HTTPStatus.OK, store.recover())

    # legacy export -----------------------------------------------------
    def _handle_export(self, payload: dict, store: store_mod.Store) -> None:
        token = payload.get("source_token")
        if not isinstance(token, str) or not token:
            raise HttpError(HTTPStatus.BAD_REQUEST, "valid source_token is required")
        selected = payload.get("streams")
        if not isinstance(selected, list) or not selected:
            raise HttpError(HTTPStatus.BAD_REQUEST, "streams must be a non-empty list")
        try:
            selected = [int(s) for s in selected]
        except (TypeError, ValueError):
            raise HttpError(HTTPStatus.BAD_REQUEST, "stream ids must be integers")
        max_concurrent = _require_int(
            payload, "max_concurrent", 1, fr.MAX_USER_CONCURRENCY
        )
        table_size = _require_int(payload, "table_size", 0, fr.MAX_USER_TABLE_SIZE)
        frame_cap = _require_int(
            payload, "frame_cap", 16384, fr.MAX_USER_FRAME_SIZE
        )
        source_path, capture_pin = store.source_for_export(token)
        out_token = uuid.uuid4().hex
        output = os.path.join(store.export_dir, f"{out_token}.h2c")
        output_pin = store.pin_output(out_token)
        with capture_pin, output_pin:
            result = parser_mod.analyze(source_path)
            try:
                info = exporter_mod.export_reproduction(
                    source_path,
                    output,
                    result,
                    selected,
                    max_concurrent,
                    table_size,
                    frame_cap,
                )
            except exporter_mod.ExportRejected as exc:
                raise HttpError(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc))
            verify = exporter_mod.reimport_verify(result, output, selected)
            store.register_artifact(out_token, "export", output, None, info)
        _json_response(
            self,
            HTTPStatus.OK,
            {
                "export": info,
                "download_token": out_token,
                "verify": verify,
            },
        )

    def _handle_reimport(self, payload: dict, store: store_mod.Store) -> None:
        token = payload.get("download_token")
        if not isinstance(token, str) or not token:
            raise HttpError(HTTPStatus.BAD_REQUEST, "valid download_token is required")
        try:
            artifact = store.artifact(token)
        except store_mod.NotFound:
            raise HttpError(HTTPStatus.BAD_REQUEST, "valid download_token is required")
        pin = store.pin_artifact(token)
        with pin:
            path = store.artifact_path(artifact)
            if not os.path.exists(path):
                raise HttpError(HTTPStatus.GONE, "artifact was reclaimed")
            result = parser_mod.analyze(path)
        _json_response(self, HTTPStatus.OK, result.as_dict())


def build_server(host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
    get_store()
    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    host = os.environ.get("H2C_HOST", "0.0.0.0")
    port = int(os.environ.get("H2C_PORT", "8080"))
    server = build_server(host, port)
    print(f"h2c workbench listening on http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
