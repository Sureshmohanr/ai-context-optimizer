"""Command-line interface; never uploads files or calls an AI API."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from . import __version__
from .core import Options, build_context

def main(argv=None):
    parser = argparse.ArgumentParser(description="Build a local, bounded JSON context bundle.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--budget", type=int, default=4000)
    parser.add_argument("--bytes-per-token", type=int, default=4)
    parser.add_argument("--max-file-bytes", type=int, default=65536)
    parser.add_argument("--max-files", type=int, default=20)
    parser.add_argument("--max-candidates", type=int, default=3000)
    parser.add_argument("--max-scan-bytes", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--max-excerpt-lines", type=int, default=120)
    parser.add_argument("--focus", action="append", default=[])
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--include-untracked", action="store_true")
    parser.add_argument("--list", dest="list_only", action="store_true",
                        help="Emit file paths and scores without source excerpts.")
    parser.add_argument("--output", type=Path, help="Write a new local file; never overwrite.")
    args = parser.parse_args(argv)
    try:
        settings = Options(budget=args.budget, bytes_per_token=args.bytes_per_token,
                           max_file_bytes=args.max_file_bytes, max_files=args.max_files,
                           max_candidates=args.max_candidates, max_scan_bytes=args.max_scan_bytes,
                           max_excerpt_lines=args.max_excerpt_lines,
                           focus=tuple(args.focus), exclude=tuple(args.exclude),
                           include_untracked=args.include_untracked, list_only=args.list_only)
        payload, report = build_context(args.root, settings)
        if args.output:
            # Exclusive creation: preserve existing output, refuse existing symlinks.
            with args.output.open("x", encoding="ascii", newline="") as target:
                target.write(payload)
        else:
            sys.stdout.buffer.write(payload.encode("ascii"))
        print(json.dumps({"selected": report.selected,
                          "estimated_tokens": report.estimated_tokens,
                          "scanned_bytes": report.scanned_bytes,
                          "counts": dict(report.counts)}, sort_keys=True), file=sys.stderr)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # Report only the exception class / controlled validation messages.
        message = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        print(f"Context build failed: {message}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
