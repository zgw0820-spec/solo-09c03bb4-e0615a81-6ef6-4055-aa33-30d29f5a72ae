"""Command-line entry point for the h2c workbench.

Examples
--------
Analyze a capture and print its summary and violations::

    python3 -I -m h2c.cli analyze path/to/capture.h2c

Build a streamed reproduction set for odd streams 1 and 3::

    python3 -I -m h2c.cli export capture.h2c out.h2c \\
        --streams 1 3 --concurrent 8 --table-size 1024 --frame-cap 16384

Materialize every bundled sample into a directory::

    python3 -I -m h2c.cli samples ./samples --include-large
"""

from __future__ import annotations

import argparse
import json
import sys

from . import exporter, merger, parser, samples, store as store_mod


def _print_json(payload: dict) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def cmd_analyze(args: argparse.Namespace) -> int:
    result = parser.analyze(args.path)
    payload = result.as_dict()
    _print_json(payload)
    return 0 if result.summary["valid"] else 2


def cmd_export(args: argparse.Namespace) -> int:
    result = parser.analyze(args.path)
    try:
        info = exporter.export_reproduction(
            args.path,
            args.output,
            result,
            args.streams,
            args.concurrent,
            args.table_size,
            args.frame_cap,
        )
    except exporter.ExportRejected as exc:
        print(f"export rejected: {exc}", file=sys.stderr)
        return 3
    verify = exporter.reimport_verify(result, args.output, args.streams)
    _print_json({"export": info, "verify": verify})
    return 0 if verify["match"] else 4


def cmd_samples(args: argparse.Namespace) -> int:
    paths = samples.materialize(args.directory, include_large=args.include_large)
    _print_json(
        {
            name: {
                "path": path,
                "label": samples.SAMPLE_META[name][0],
                "legal": samples.SAMPLE_META[name][1],
            }
            for name, path in sorted(paths.items())
        }
    )
    return 0


def _open_store(args: argparse.Namespace) -> store_mod.Store:
    return store_mod.Store(args.data_dir)


def cmd_commit(args: argparse.Namespace) -> int:
    store = _open_store(args)
    if args.capture:
        result = parser.analyze(args.capture)
        token, _ = store.register_existing_capture(
            args.capture, args.label or args.capture, result
        )
    else:
        token = args.capture_token
        if not token:
            print("either --capture or --capture-token is required", file=sys.stderr)
            return 2
    puts = []
    for name, raw_stream in args.put:
        try:
            sid = int(raw_stream)
        except ValueError:
            print(f"--put stream must be an integer, got {raw_stream!r}", file=sys.stderr)
            return 2
        puts.append({"name": name, "capture_token": token, "stream": sid})
    try:
        result = store.commit(args.request_no, args.expected_version, puts, args.delete)
    except store_mod.StoreError as exc:
        print(f"commit rejected: {exc}", file=sys.stderr)
        return 3
    _print_json(result)
    return 0


def cmd_versions(args: argparse.Namespace) -> int:
    store = _open_store(args)
    if args.version is not None:
        _print_json(store.version_summary(args.version))
    else:
        _print_json(store.list_versions())
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        _print_json(store.set_snapshot(args.version, not args.unlock))
    except store_mod.StoreError as exc:
        print(f"snapshot rejected: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_merge(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        merged = merger.build_merged(
            store, args.version, args.output, args.table_size, args.frame_cap
        )
    except exporter.ExportRejected as exc:
        print(f"merge rejected: {exc}", file=sys.stderr)
        return 3
    _print_json(merged)
    return 0 if merged["verify"]["match"] else 4


def cmd_compact(args: argparse.Namespace) -> int:
    store = _open_store(args)
    _print_json(store.compact())
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    store = _open_store(args)
    _print_json(store.recover())
    return 0


def build_parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description="h2c cleartext HTTP/2 workbench CLI")
    sub = top.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="validate a .h2c capture")
    analyze.add_argument("path")
    analyze.set_defaults(func=cmd_analyze)

    export = sub.add_parser("export", help="stream a reproduction .h2c")
    export.add_argument("path")
    export.add_argument("output")
    export.add_argument("--streams", type=int, nargs="+", required=True)
    export.add_argument("--concurrent", type=int, default=8)
    export.add_argument("--table-size", type=int, default=1024)
    export.add_argument("--frame-cap", type=int, default=16384)
    export.set_defaults(func=cmd_export)

    sample = sub.add_parser("samples", help="write bundled sample captures")
    sample.add_argument("directory")
    sample.add_argument("--include-large", action="store_true")
    sample.set_defaults(func=cmd_samples)

    commit = sub.add_parser("commit", help="atomically bind streams into a new version")
    commit.add_argument("request_no")
    commit.add_argument("--capture")
    commit.add_argument("--capture-token")
    commit.add_argument("--label")
    commit.add_argument("--expected-version", type=int)
    commit.add_argument(
        "--put", nargs=2, action="append", metavar=("NAME", "STREAM"), default=[]
    )
    commit.add_argument("--delete", action="append", default=[])
    commit.add_argument("--data-dir", default=None)
    commit.set_defaults(func=cmd_commit)

    versions = sub.add_parser("versions", help="list versions or show one summary")
    versions.add_argument("--version", type=int)
    versions.add_argument("--data-dir", default=None)
    versions.set_defaults(func=cmd_versions)

    snapshot = sub.add_parser("snapshot", help="lock or unlock a version snapshot")
    snapshot.add_argument("version", type=int)
    snapshot.add_argument("--unlock", action="store_true")
    snapshot.add_argument("--data-dir", default=None)
    snapshot.set_defaults(func=cmd_snapshot)

    merge = sub.add_parser("merge", help="seal a version into one .h2c")
    merge.add_argument("version", type=int)
    merge.add_argument("output")
    merge.add_argument("--table-size", type=int, default=1024)
    merge.add_argument("--frame-cap", type=int, default=16384)
    merge.add_argument("--data-dir", default=None)
    merge.set_defaults(func=cmd_merge)

    compact = sub.add_parser("compact", help="reclaim old versions and idle data")
    compact.add_argument("--data-dir", default=None)
    compact.set_defaults(func=cmd_compact)

    recover = sub.add_parser("recover", help="replay journal and sweep residue")
    recover.add_argument("--data-dir", default=None)
    recover.set_defaults(func=cmd_recover)
    return top


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
