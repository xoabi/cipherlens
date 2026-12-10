"""CipherLens command line interface, with lazy access to the upstream engine."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from . import __version__
from .analysis import CHUNK_SIZE, analyze_file, new_report
from .report import write_reports


ENGINE_SWITCHES = {
    "-debug": "Enable debugging logging",
    "-meta": "Inspect image metadata",
    "-imageTransform": "Save image transformations",
    "-bruteLSB": "Brute-force LSB extraction",
    "-extractLSB": "Extract selected LSB channels and bit positions",
    "-extract_frames": "Split animated images into frames",
    "-trailing": "Check for trailing data",
    "-steghide": "Check for Steghide hidden data",
    "-exif": "Inspect EXIF metadata",
    "-xmp": "Inspect XMP metadata",
    "-carve": "Carve/extract embedded files",
}
ENGINE_VALUES = {
    "-password": {"help": "Password for extraction"},
    "-wordlist": {"help": "Wordlist for password attempts"},
    "-colorMap": {"nargs": "*", "type": int, "help": "Analyze color map (optional indexes to keep)"},
    "-colorMapRange": {"nargs": 2, "type": int, "help": "Color map range: Start End"},
    "-red": {"nargs": "+", "type": int, "help": "Red-channel bit indexes"},
    "-green": {"nargs": "+", "type": int, "help": "Green-channel bit indexes"},
    "-blue": {"nargs": "+", "type": int, "help": "Blue-channel bit indexes"},
    "-alpha": {"nargs": "+", "type": int, "help": "Alpha-channel bit indexes"},
}


def add_engine_options(parser):
    group = parser.add_argument_group("Full analysis options (run alongside CipherLens reports)")
    for option, help_text in ENGINE_SWITCHES.items():
        group.add_argument(option, dest="engine_" + option[1:], action="store_true",
                           default=argparse.SUPPRESS, help=help_text)
    for option, settings in ENGINE_VALUES.items():
        group.add_argument(option, dest="engine_" + option[1:], metavar=option[1:].upper(),
                           default=argparse.SUPPRESS, **settings)


def engine_arguments(args):
    result = []
    for option in list(ENGINE_SWITCHES) + list(ENGINE_VALUES):
        name = "engine_" + option[1:]
        if not hasattr(args, name):
            continue
        if option in ENGINE_VALUES:
            value = getattr(args, name)
            if isinstance(value, list):
                result.append(option)
                result.extend(str(item) for item in value)
            else:
                # Preserve leading dashes in passwords/wordlist names as values.
                result.append(option + "=" + str(value))
        else:
            result.append(option)
    return result


def normalize_engine_options(args, parser):
    """Keep CLI operations equivalent to the GUI's validated selections."""
    channels = [getattr(args, "engine_" + channel, []) for channel in ("red", "green", "blue", "alpha")]
    if any(index < 0 or index > 7 for indexes in channels for index in indexes):
        parser.error("channel bit positions must be between 0 and 7")
    if getattr(args, "engine_extractLSB", False) and not any(channels):
        parser.error("-extractLSB requires at least one channel bit position (-red, -green, -blue or -alpha)")
    if any(channels) and not getattr(args, "engine_extractLSB", False):
        parser.error("channel bit positions require -extractLSB")
    if any(index < 0 or index > 255 for index in getattr(args, "engine_colorMap", [])):
        parser.error("color-map indexes must be between 0 and 255")
    palette_range = getattr(args, "engine_colorMapRange", None)
    if palette_range is not None and not 0 <= palette_range[0] < palette_range[1] <= 256:
        parser.error("color-map range requires 0 <= start < end <= 256 (end is exclusive)")
    for name in ("password", "wordlist"):
        if "\x00" in getattr(args, "engine_" + name, ""):
            parser.error(name + " must not contain a NUL character")
    # The inherited image -meta hook returns without doing work. The public
    # CipherLens option must perform the same useful EXIF/XMP work as the GUI.
    if getattr(args, "engine_meta", False):
        args.engine_exif = True
        args.engine_xmp = True
    if hasattr(args, "engine_password") or hasattr(args, "engine_wordlist"):
        args.engine_steghide = True


def event_destination(paths, output):
    """Optional machine-readable progress, never mixed into human/native logs."""
    name = os.environ.get("CIPHERLENS_EVENT_FILE")
    if not name:
        return None
    try:
        destination = Path(name).resolve()
        # A mistaken environment variable must never append to evidence/reports.
        protected = set(paths) | {output / "report.json", output / "report.html"}
        return None if destination in protected else destination
    except (OSError, ValueError):
        return None


def emit_event(destination, event, **values):
    if destination is None:
        return
    try:
        with destination.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(dict(event=event, **values), ensure_ascii=True) + "\n")
            stream.flush()
    except (OSError, ValueError):
        # Monitoring is optional. A missing/unwritable sidecar cannot stop a scan.
        pass


def positive_int(value):
    try:
        result = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a positive integer")
    if result < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return result


def make_parser():
    parser = argparse.ArgumentParser(
        prog="cipherlens",
        description="CipherLens: file triage, steganography analysis, and batch reports.",
        epilog="Full analysis is the default. Select individual modules or use --quick for portable triage.",
        allow_abbrev=False,
    )
    parser.add_argument("files", nargs="*", help="Files or directories to analyze")
    parser.add_argument("--version", action="version", version=f"CipherLens {__version__}")
    parser.add_argument("--out", "-out", type=Path, default=Path("cipherlens-results"), help="Report directory (default: cipherlens-results)")
    parser.add_argument("-r", "--recursive", action="store_true", help="Include subdirectories of input directories")
    parser.add_argument("--scan-mib", type=positive_int, default=16, help="First MiB scanned for strings, signatures and PNG structure (default: 16); hash and entropy cover the entire file")
    parser.add_argument("--min-string", type=positive_int, default=6, help="Minimum ASCII string length (default: 6)")
    parser.add_argument("--max-findings", type=positive_int, default=100, help="Maximum strings and signature hints per file (default: 100 each)")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--quick", action="store_true", help="Only run portable triage/reports; skip the original engine")
    modes.add_argument("--deep", action="store_true", help="Compatibility flag: full original-engine analysis is already the default")
    parser.add_argument("--deep-help", action="store_true", help="Show the original engine's analysis options")
    add_engine_options(parser)
    return parser


def load_engine():
    try:
        from cipherlens_engine.engine import AnalysisEngine
    except (ImportError, OSError) as error:
        raise RuntimeError(
            f"Deep engine unavailable: {error}. Install with python -m pip install -e \".[full]\" "
            "and run cipherlens-install-deps on a supported Linux/macOS system. "
            "Full analysis is the default. Use --quick only if you want portable triage without the engine."
        ) from error
    return AnalysisEngine


def collect_inputs(inputs, recursive, output):
    """Snapshot inputs before writing reports; exclude a nested output folder."""
    paths, errors, seen = [], [], set()
    output = output.resolve()
    for name in inputs:
        path = Path(name).resolve()
        if not path.exists():
            errors.append({"path": str(path), "error": "Input does not exist"})
            continue
        try:
            candidates = sorted(path.rglob("*") if recursive else path.iterdir()) if path.is_dir() else [path]
            for candidate in candidates:
                resolved = candidate.resolve()
                if not candidate.is_file():
                    continue
                if path.is_dir() and (resolved == output or output in resolved.parents):
                    continue
                if resolved not in seen:
                    seen.add(resolved)
                    paths.append(resolved)
        except OSError as error:
            errors.append({"path": str(path), "error": str(error)})
    return paths, errors


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    upstream = []
    if "--" in argv:
        separator = argv.index("--")
        argv, upstream = argv[:separator], argv[separator + 1:]
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.deep_help:
        try:
            load_engine()(args=["--help"])
        except RuntimeError as error:
            parser.error(str(error))
        return 0
    if not args.files:
        parser.error("provide at least one input file or directory")
    # CipherLens owns the input and output paths; engine options may not override them.
    if any(arg == "-out" or arg.startswith("-out=") for arg in upstream):
        parser.error("use --out before -- to set the output directory")
    if upstream:
        # Accept the previous separator syntax too, while validating every engine option.
        legacy = argparse.ArgumentParser(prog="cipherlens", add_help=False, allow_abbrev=False)
        add_engine_options(legacy)
        args = legacy.parse_args(upstream, namespace=args)
    normalize_engine_options(args, parser)
    upstream = engine_arguments(args)
    if args.quick and upstream:
        parser.error("--quick skips the original engine and cannot be combined with its analysis options")
    engine = None
    if not args.quick:
        try:
            engine = load_engine()
        except RuntimeError as error:
            parser.error(str(error))
    report = new_report()
    working_directory = Path.cwd()
    args.out = args.out.resolve()
    paths, report["errors"] = collect_inputs(args.files, args.recursive, args.out)
    events = event_destination(paths, args.out)
    if not paths and not report["errors"]:
        report["errors"].append({"path": ", ".join(args.files), "error": "No input files found"})
    for index, path in enumerate(paths, 1):
        item = None
        failure = None
        emit_event(events, "file_started", path=str(path), index=index, total=len(paths))
        print(f"Analyzing {index}/{len(paths)}: {path.name}", flush=True)
        try:
            item = analyze_file(path, args.scan_mib * CHUNK_SIZE, args.min_string, args.max_findings)
            report["files"].append(item)
            emit_event(events, "triage_completed", path=str(path), report=item)
            print(f"CipherLens | {path.name} | {item['header_type']} | {item['size_bytes']:,} bytes")
            print(f"  SHA-256: {item['sha256']}")
            print(f"  Entropy: {item['entropy_bits_per_byte']:.4f}/8 | strings: {len(item['strings'])} | signature hints: {len(item['signature_hints'])}")
            if item["png_trailing"].get("size_bytes", 0):
                print(f"  PNG trailing data: {item['png_trailing']['size_bytes']:,} bytes")
            for warning in item["warnings"]:
                print(f"  Note: {warning}")
            if engine:
                key = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
                destination = args.out.resolve() / "deep" / f"{path.stem[:60]}-{key}"
                item["deep_analysis"] = {"status": "running", "output": str(destination)}
                emit_event(events, "engine_started", path=str(path), output=str(destination))
                try:
                    engine(args=[str(path), "-out", str(destination)] + upstream).run()
                    item["deep_analysis"] = {"status": "completed", "output": str(destination)}
                except (Exception, SystemExit) as error:
                    if isinstance(error, SystemExit) and error.code in (0, None):
                        item["deep_analysis"] = {"status": "help_requested"}
                    else:
                        failure = f"Deep analysis failed: {error}"
                        item["deep_analysis"] = {"status": "failed", "error": str(error), "output": str(destination)}
                        report["errors"].append({"path": str(path), "error": failure})
                finally:
                    # Native extractors may change directory before failing.
                    # Keep subsequent inputs and report paths independent of that.
                    os.chdir(str(working_directory))
        except (OSError, ValueError) as error:
            failure = str(error)
            report["errors"].append({"path": str(path), "error": failure})
        finally:
            values = {"path": str(path), "index": index, "total": len(paths),
                      "status": "failed" if failure else "completed", "error": failure}
            if item is not None:
                values["report"] = item
            emit_event(events, "file_completed", **values)
    for error in report["errors"]:
        print(f"CipherLens: {error['path']}: {error['error']}", file=sys.stderr)
    try:
        emit_event(events, "report_writing", total=len(paths))
        json_path, html_path = write_reports(report, args.out)
    except (OSError, ValueError) as error:
        print(f"CipherLens: cannot write reports: {error}", file=sys.stderr)
        emit_event(events, "job_completed", status="failed", completed=len(paths), total=len(paths), error=str(error))
        return 1
    print(f"Reports: {json_path.resolve()}\n         {html_path.resolve()}")
    emit_event(events, "job_completed", status="failed" if report["errors"] else "completed",
               completed=len(paths), total=len(paths), errors=report["errors"])
    return 1 if report["errors"] else 0


def install_deps():
    if sys.platform == "win32":
        print("CipherLens basic scanning needs no native dependencies. Use WSL/Linux for the deep engine.", file=sys.stderr)
        return 1
    try:
        from cipherlens_native.install_deps import main as install
    except ImportError as error:
        print(f'Install the full extra first: python -m pip install -e ".[full]" ({error})', file=sys.stderr)
        return 1
    return install()


def hide_lsb():
    try:
        from cipherlens_engine.hide_lsb import main as hide
    except (ImportError, OSError) as error:
        print(f'Install the full extra first: python -m pip install -e ".[full]" ({error})', file=sys.stderr)
        return 1
    return hide()
