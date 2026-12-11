"""HTTP workbench server (Python standard library only).

Endpoints
---------
``GET  /``                      single-page workbench UI
``GET  /api/health``            liveness probe; current analysis state is
                                never mutated by a probe
``GET  /api/samples``           list bundled legal/violation samples
``POST /api/analyze``           multipart upload of a .h2c capture
``POST /api/analyze/sample``    analyze a bundled sample by name
``POST /api/export``            build a streamed reproduction set
``POST /api/reimport``          re-parse an exported file and compare
``GET  /api/download/<token>``  download a produced .h2c file
``GET  /api/state``             current workbench state (idempotent)

Uploaded bytes are treated as untrusted and stored in their own isolated
directory; the parser only ever reads them through the streaming layer.
"""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import exporter as exporter_mod
from . import frames as fr
from . import parser as parser_mod
from . import samples

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DATA_ROOT = os.environ.get("H2C_DATA_DIR", os.path.join(BASE_DIR, "data"))
UPLOAD_DIR = os.path.abspath(os.path.join(DATA_ROOT, "uploads"))
EXPORT_DIR = os.path.abspath(os.path.join(DATA_ROOT, "exports"))
SAMPLE_DIR = os.path.abspath(os.path.join(DATA_ROOT, "samples"))
MAX_UPLOAD_BYTES = 256 * 1024 * 1024

for directory in (UPLOAD_DIR, EXPORT_DIR, SAMPLE_DIR):
    os.makedirs(directory, exist_ok=True)

_state_lock = threading.Lock()
# token -> {"path", "kind", "summary"} for produced artifacts
_artifacts: dict[str, dict] = {}
_current: dict | None = None  # last analyzed capture descriptor


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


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


def _read_multipart(body: bytes, content_type: str) -> tuple[str, bytes]:
    match = re.search(r'boundary=("?)([^";]+)\1', content_type)
    if not match:
        raise HttpError(HTTPStatus.BAD_REQUEST, "missing multipart boundary")
    boundary = ("--" + match.group(2)).encode()
    parts = body.split(boundary)
    for part in parts:
        if not part or part in (b"--", b"--\r\n", b"\r\n"):
            continue
        if b"\r\n\r\n" not in part:
            continue
        header_blob, content = part.split(b"\r\n\r\n", 1)
        if b'name="file"' not in header_blob:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        filename_match = re.search(
            rb'filename="([^"]+)"', header_blob
        )
        filename = filename_match.group(1).decode("utf-8", "replace") if filename_match else "upload.h2c"
        return os.path.basename(filename), content
    raise HttpError(HTTPStatus.BAD_REQUEST, "multipart file part not found")


def _store_upload(filename: str, content: bytes) -> str:
    if len(content) > MAX_UPLOAD_BYTES:
        raise HttpError(
            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            f"upload exceeds {MAX_UPLOAD_BYTES} bytes",
        )
    token = uuid.uuid4().hex
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename)) or "upload.h2c"
    target = os.path.join(UPLOAD_DIR, f"{token}_{safe_name}")
    with open(target, "wb") as out:
        out.write(content)
    return target


def _analyze_path(path: str, label: str) -> dict:
    global _current
    result = parser_mod.analyze(path)
    descriptor = {
        "token": uuid.uuid4().hex,
        "path": path,
        "label": label,
        "summary": result.summary,
    }
    with _state_lock:
        _artifacts[descriptor["token"]] = {
            "path": path,
            "kind": "source",
            "summary": result.summary,
        }
        _current = descriptor
    payload = result.as_dict()
    payload["source_token"] = descriptor["token"]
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


class Handler(BaseHTTPRequestHandler):
    server_version = "h2c-workbench/1.0"

    def log_message(self, fmt: str, *args) -> None:  # quiet, structured logging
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

    def do_GET(self) -> None:  # noqa: N802
        route = self.path.split("?", 1)[0]
        if route in ("/", "/index.html"):
            self._send_static("index.html", "text/html; charset=utf-8")
            return
        if route == "/api/health":
            with _state_lock:
                current = _current["label"] if _current else None
            _json_response(
                self,
                HTTPStatus.OK,
                {"status": "alive", "current_capture": current},
            )
            return
        if route == "/api/state":
            with _state_lock:
                _json_response(
                    self,
                    HTTPStatus.OK,
                    {
                        "current": _current,
                        "artifacts": sorted(_artifacts),
                    },
                )
            return
        if route == "/api/samples":
            sample_paths = samples.materialize(SAMPLE_DIR)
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
            token = download.group(1)
            with _state_lock:
                artifact = _artifacts.get(token)
            if not artifact:
                _json_response(self, HTTPStatus.NOT_FOUND, {"error": "unknown token"})
                return
            try:
                with open(artifact["path"], "rb") as fh:
                    body = fh.read()
            except OSError:
                _json_response(self, HTTPStatus.NOT_FOUND, {"error": "file missing"})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{os.path.basename(artifact["path"])}"',
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        _json_response(self, HTTPStatus.NOT_FOUND, {"error": "unknown route"})

    def do_POST(self) -> None:  # noqa: N802
        route = self.path.split("?", 1)[0]
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > MAX_UPLOAD_BYTES + 4096:
                raise HttpError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
            body = self.rfile.read(length) if length else b""
            if route == "/api/analyze":
                filename, content = _read_multipart(
                    body, self.headers.get("Content-Type", "")
                )
                path = _store_upload(filename, content)
                _json_response(self, HTTPStatus.OK, _analyze_path(path, filename))
                return
            payload = json.loads(body.decode("utf-8")) if body else {}
            if route == "/api/analyze/sample":
                name = payload.get("name", "")
                if name not in samples.SAMPLE_BUILDERS:
                    raise HttpError(HTTPStatus.BAD_REQUEST, "unknown sample name")
                sample_paths = samples.materialize(SAMPLE_DIR)
                _json_response(
                    self,
                    HTTPStatus.OK,
                    _analyze_path(sample_paths[name], f"sample:{name}"),
                )
                return
            if route == "/api/export":
                self._handle_export(payload)
                return
            if route == "/api/reimport":
                self._handle_reimport(payload)
                return
            _json_response(self, HTTPStatus.NOT_FOUND, {"error": "unknown route"})
        except HttpError as exc:
            _json_response(self, exc.status, {"error": exc.message})
        except (json.JSONDecodeError, UnicodeDecodeError):
            _json_response(self, HTTPStatus.BAD_REQUEST, {"error": "invalid JSON body"})
        except Exception as exc:  # keep the service alive on malformed input
            _json_response(
                self,
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"internal error: {type(exc).__name__}: {exc}"},
            )

    def _resolve_source(self, payload: dict) -> tuple[str, parser_mod.ParseResult]:
        token = payload.get("source_token")
        with _state_lock:
            artifact = _artifacts.get(token) if token else None
        if not artifact or artifact["kind"] != "source":
            raise HttpError(HTTPStatus.BAD_REQUEST, "valid source_token is required")
        path = artifact["path"]
        if not os.path.exists(path):
            raise HttpError(HTTPStatus.CONFLICT, "source capture no longer exists")
        return path, parser_mod.analyze(path)

    def _handle_export(self, payload: dict) -> None:
        source_path, result = self._resolve_source(payload)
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
        token = uuid.uuid4().hex
        output = os.path.join(EXPORT_DIR, f"{token}.h2c")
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
        with _state_lock:
            _artifacts[token] = {
                "path": output,
                "kind": "export",
                "summary": verify["reimported_summary"],
            }
        _json_response(
            self,
            HTTPStatus.OK,
            {
                "export": info,
                "download_token": token,
                "verify": verify,
            },
        )

    def _handle_reimport(self, payload: dict) -> None:
        token = payload.get("download_token")
        with _state_lock:
            artifact = _artifacts.get(token) if token else None
        if not artifact or artifact["kind"] != "export":
            raise HttpError(HTTPStatus.BAD_REQUEST, "valid download_token is required")
        result = parser_mod.analyze(artifact["path"])
        _json_response(self, HTTPStatus.OK, result.as_dict())


def build_server(host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    host = os.environ.get("H2C_HOST", "0.0.0.0")
    port = int(os.environ.get("H2C_PORT", "8080"))
    server = build_server(host, port)
    print(f"h2c workbench listening on http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
