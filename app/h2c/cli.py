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

from . import exporter, parser, samples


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
    return top


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
