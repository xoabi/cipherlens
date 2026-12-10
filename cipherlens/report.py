"""JSON and self-contained, escaped HTML reports."""

import html
import json
from pathlib import Path


def write_reports(report, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "report.json"
    html_path = directory / "report.html"
    # Refuse to overwrite an analyzed input that happens to have a report name.
    inputs = {Path(item["path"]).resolve() for item in report["files"]}
    if json_path.resolve() in inputs or html_path.resolve() in inputs:
        raise ValueError("Report output would overwrite an input file; choose another --out directory")
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return json_path, html_path


def render_html(report):
    def esc(value):
        return html.escape(str(value), quote=True)

    sections = []
    for item in report["files"]:
        signatures = "".join(
            f'<tr><td>{esc(hint["type"])}</td><td>{hint["offset"]} / {hint["offset"]:#x}</td>'
            f'<td>{"embedded hint" if hint["embedded"] else "header"}</td></tr>'
            for hint in item["signature_hints"]
        )
        strings = "".join(
            f'<tr><td>{entry["offset"]:#x}</td><td>{entry["length"]}</td>'
            f'<td><code>{esc(entry["text"])}{"…" if entry["preview_truncated"] else ""}</code></td></tr>'
            for entry in item["strings"]
        )
        warnings = "".join(f"<li>{esc(warning)}</li>" for warning in item["warnings"])
        sections.append(
            f'<section><h2>{esc(Path(item["path"]).name)}</h2><p>{esc(item["path"])}</p>'
            f'<dl><dt>Type</dt><dd>{esc(item["header_type"])}</dd>'
            f'<dt>Size</dt><dd>{item["size_bytes"]:,} bytes</dd>'
            f'<dt>SHA-256</dt><dd><code>{esc(item["sha256"])}</code></dd>'
            f'<dt>Entropy</dt><dd>{item["entropy_bits_per_byte"]:.4f} / 8 bits per byte</dd>'
            f'<dt>Scanned for hints</dt><dd>{item["scanned_bytes"]:,} bytes</dd>'
            f'<dt>PNG trailing data</dt><dd>{esc(json.dumps(item["png_trailing"]))}</dd>'
            f'<dt>Deep analysis</dt><dd>{esc(json.dumps(item.get("deep_analysis", {"status": "not_requested"})))}</dd></dl>'
            f'<ul class="warning">{warnings}</ul><h3>Signature hints</h3>'
            f'<table><thead><tr><th>Type</th><th>Offset</th><th>Location</th></tr></thead><tbody>{signatures}</tbody></table>'
            f'<h3>Readable strings</h3><table><thead><tr><th>Offset</th><th>Length</th><th>Preview</th></tr></thead>'
            f'<tbody>{strings}</tbody></table></section>'
        )
    errors = "".join(f'<li>{esc(error["path"])}: {esc(error["error"])}</li>' for error in report["errors"])
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>CipherLens analysis report</title><style>'
        'body{font:15px/1.6 "Trebuchet MS",sans-serif;background:#fff;color:#20272c;margin:auto;padding:36px;max-width:1100px}'
        'h1,h2,h3{font-family:Bahnschrift,"Arial Narrow",sans-serif;font-weight:600}'
        'h1{font-size:36px;letter-spacing:-1px;border-bottom:5px solid #ff5a2f;padding-bottom:18px}'
        'section{padding:24px 0;margin:24px 0;border-top:1px solid #dce1e4}'
        'table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px;border-bottom:1px solid #e6e9ec}'
        'td,dd,p,code{overflow-wrap:anywhere}code{font-family:Consolas,"Liberation Mono",monospace}'
        'dt{font-weight:bold}dd{margin:0 0 12px}th{background:#f1f4f6;font-size:12px}'
        '.warning{color:#af361c}::selection{background:#fff17a}</style></head><body>'
        f'<h1>Analysis report</h1><p>{esc(report["created_utc"])}</p>'
        f'<p>{esc(report["interpretation"])}</p><ul class="warning">{errors}</ul>'
        + "".join(sections) + '</body></html>'
    )
