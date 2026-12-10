# CipherLens

CipherLens is a local file-triage and steganography toolkit for OSINT and digital forensics. Analyze one file or a batch from the terminal or browser, inspect each file's findings, and export a record of the analysis.

CipherLens builds on [StegoVeritas](https://github.com/bannsec/stegoVeritas), the original steganography toolkit by **Michael Bann (@bannsec) and its contributors**. They created the analysis engine that powers CipherLens's image transformations, bit-plane analysis, metadata inspection, and file carving.

## Why I built CipherLens

I started CipherLens as an OSINT project because I wanted a repeatable way to examine a collection of images, decide which ones deserved a closer look, and share the findings with someone else. StegoVeritas already provided the extraction and image-analysis tools I needed. I built on that engine to bring initial triage, deeper inspection, and reporting into one workflow.

| Workflow improvement | What CipherLens adds |
| --- | --- |
| Triage files before deeper analysis | A quick mode summarizes whole-file SHA-256 and byte entropy, shows strings and signature hints with offsets, and checks for data appended after a PNG's end marker. This helps identify files and offsets worth inspecting. |
| Analyze a collection in one run | Pass multiple files or a directory. Findings and artifacts stay associated with each input, including files with identical names in different folders. |
| Review and document findings | The local browser interface runs the same CLI and lets you switch between files, inspect their artifacts, and follow analysis progress. Export an HTML report for human review or JSON for scripts and reproducible comparisons. |

These improvements make CipherLens better suited to OSINT batch review and reporting. Its full-analysis mode still uses the inherited extraction engine. A signature match or high entropy is a lead that needs verification.

## Install on Linux or WSL

Requires Python 3.8 or newer. Ubuntu/WSL is recommended for full analysis.

```bash
git clone https://github.com/xoabi/cipherlens.git
cd cipherlens
python3 -m venv .venv-linux
source .venv-linux/bin/activate
python -m pip install -e '.[web]'
cipherlens-install-deps
```

If Ubuntu cannot create the environment, install its `python3-venv` package first. The dependency installer uses your OS package manager and may ask for `sudo`. It installs native tools required for features such as metadata, carving, and Steghide extraction. Reactivate the environment in new terminals. Omit `[web]` for a CLI-only install.

## Run an analysis

The commands below use fixtures included in the repository. Replace the paths with your own inputs as needed.

| Task | Command |
| --- | --- |
| Full automatic scan | `cipherlens tests/images/owl_nosteg.jpg` |
| Quick batch scan | `cipherlens tests/images/owl_nosteg.jpg tests/images/owl_trailing.png --quick` |
| Recursive collection | `cipherlens evidence/ -r --out case-results` |
| EXIF and XMP metadata | `cipherlens tests/images/owl_exif1.jpg -exif -xmp` |
| Image transforms and bit planes | `cipherlens tests/images/owl_nosteg.jpg -imageTransform` |
| Extract red-channel bit 0 | `cipherlens tests/images/lsb_red_0.png -extractLSB -red 0` |
| Try preset LSB extraction patterns | `cipherlens tests/images/lsb_red_0.png -bruteLSB` |
| Inspect and extract trailing data | `cipherlens tests/images/owl_trailing.png -trailing` |
| Carve recognizable file structures | `cipherlens tests/multi/bin_with_zip_inside -carve` |
| View all options | `cipherlens --help` |

Full is the default. Selecting individual modules runs those modules alongside the triage checks. `--quick` runs just the portable checks and reports. To change what the hint scan retains, use `--scan-mib`, `--min-string`, and `--max-findings`.

### Browser interface

Run `cipherlens-web` and open [the local interface](http://127.0.0.1:5000). Upload files or a folder, choose a scan mode, and use the file selector to switch between findings and artifacts. For storage, progress, and native dependency details, see the [web guide](website/README.md).

### Windows quick mode

Use PowerShell for basic triage, or WSL for full analysis.

```powershell
git clone https://github.com/xoabi/cipherlens.git
cd cipherlens
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[web]"
.\.venv\Scripts\cipherlens.exe tests\images\owl_trailing.png --quick
.\.venv\Scripts\cipherlens-web.exe
```

Choose **Quick** when using the browser on native Windows. For a portable scan directly from a source checkout, run `python -m cipherlens tests/images/owl_trailing.png --quick`.

## Where results go

- `cipherlens-results/report.html` is a readable summary. `report.json` contains the structured findings, source paths, and per-file analysis status.
- `cipherlens-results/deep/<name>-<path-hash>/` contains full-analysis artifacts, including generated images and metadata. Look in its `keepers/` folder for retained carving candidates, and in the file's output folder for direct extractions such as `trailing_data.bin`.
- `--out` changes the output directory. Use a new output directory for each case to keep reports and artifacts together. Browser jobs store uploaded files and results locally in the server's job directory.

## What the findings mean for OSINT

| Finding | How to use it |
| --- | --- |
| SHA-256 | Compare exact copies or confirm you are examining the same bytes as a colleague. Origin and authorship require separate evidence. |
| Entropy | Measures byte-frequency uncertainty from 0 to 8 bits per byte. JPEG compression can produce a high value by itself. |
| ASCII strings | Look for URLs, identifiers, or text at a reported byte offset. Random-looking fragments are common in compressed data. |
| Signature hints | Inspect the surrounding bytes before treating a short signature match as a recovered file. |
| Metadata | Use GPS, timestamps, and software tags as leads and corroborate them independently. |
| PNG trailers, bit planes, and carving | Check for appended or encoded content, then validate any recovered data separately. A transformed image is a generated view. |

SHA-256 and entropy cover the entire input. Strings, signatures, and PNG structure are examined within the first 16 MiB by default. PNG checks follow chunk boundaries and verify the IEND CRC. Inspect logs and artifacts as well as the summary, and review reports for local paths or sensitive extracted values before sharing.

## Development

```bash
python -m unittest discover -s tests/cipherlens_tests -v
python -m unittest discover -s website/tests -v
node --test website/tests/frontend.test.cjs
python tests/native_smoke.py
```

The web suite requires Flask, and the last command requires the full native toolchain. Node.js is used only by the frontend tests. Core triage is in `cipherlens/`, native analysis modules are in `cipherlens_engine/`, and the Flask server and browser assets are in `website/`.

## Credits and license

The original StegoVeritas engine is credited to Michael Bann and its contributors. See [upstream provenance](UPSTREAM.md) for the source revision and [change history](CHANGES.md) for the CipherLens modifications. The project is distributed under the [GNU GPL v2](LICENSE.md).
