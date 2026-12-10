# CipherLens web interface

A local browser interface for the existing CipherLens CLI. Upload files, choose
analysis options, and inspect real findings, transformed images, extracted files,
readable strings, signatures, and the analysis log. Full original-engine analysis
and the added checks run together by default. Quick mode explicitly skips the
original engine.

## Run in WSL/Linux

From the CipherLens project root:

```bash
source .venv-linux/bin/activate
python -m pip install -e ".[web]"
# Only needed if the native tools have not already been installed:
cipherlens-install-deps
cipherlens-web
```

Open **http://127.0.0.1:5000** in your Windows or Linux browser. Stop the server
with Ctrl+C. On subsequent runs, activate the environment and run `cipherlens-web`.
No Node.js, frontend build, external fonts, or CDN is required.

Equivalent source invocation:

```bash
python -m website.app
```

To change the port or job storage directory:

```bash
cipherlens-web --port 5050 --data-dir ./my-analysis-jobs
```

Native Windows supports the GUI's quick scans. Run the web server inside WSL/Linux
to use the original engine with its native tools. The status indicator reports
which serving environment can load the engine and warns about missing tools.

## Workflow

1. Drop files, use the file picker, or choose a folder to include its files
   recursively. The upload limit is 64 MiB per
   request, with at most 32 input files.
2. Leave full automatic analysis selected, or select original modules explicitly.
   Original module selections follow the CLI's behavior: they replace its automatic
   module selection while retaining the added checks and reports.
3. For Steghide, supply a password or upload a wordlist if needed. Passwords and
   wordlists are used as analysis inputs, not instructions or server file paths.
4. Run the analysis. Jobs run one at a time, with cancellation and a 30-minute
   timeout. You can queue additional work.
5. Inspect each input's findings, search strings, view transformed images at full
   size, read the log, and download reports and extracted artifacts.

The added scanner examines the first 16 MiB for strings, signatures, and PNG
structure by default; its limits are configurable. Hashes and entropy cover the
whole file. Signatures and entropy are investigative hints, not verdicts.
Original modules can emit warnings even when the engine returns successfully;
inspect the log as well as the report.

## Files and architecture

```text
website/
  app.py                 Flask API, local server, and CLI job workers
  __init__.py
  static/
    index.html           Upload, configuration, and results interface
    style.css            Bright white/orange theme and responsive workspace layout
    app.js               Uploads, status polling, and results rendering
  tests/
    test_web.py          API and real quick-scan integration tests
  .jobs/                 Uploaded files and generated results (Git-ignored)
```

The browser posts structured options and files to Flask. The server invokes the
same `python -m cipherlens` command in a separate process for each job; the web
interface does not reimplement the analysis algorithms. Job state/history is
kept for the current server session. Files remain under `.jobs/` until removed;
the API can delete a finished job. Old folders are not automatically restored
into the history after a restart.

The default server binds to loopback and accepts local hosts. It is intended for
your local installation, including WSL's localhost forwarding. Download paths
are confined to each job, and arbitrary extracted HTML/SVG files download rather
than execute in the application. Analysis runs in the server's environment,
using that environment's installed tools and normal user permissions.

## Tests

```bash
python -m unittest discover -s website/tests -v
python -m unittest discover -s tests/cipherlens_tests -v
```

The API tests include actual quick-mode CLI subprocess execution. Native-engine
integration additionally requires the original Python and OS dependencies.

A full automatic browser run was also verified in the project's WSL environment
on 2026-10-25: the original engine generated 51 raster outputs and recovered
`message.txt` from a controlled PNG with an appended ZIP. Reports, whole-file
hashes, string filtering, history restoration, and image inspection were checked.

## Credits

The web interface was added by CipherLens and runs the CLI, which uses the
[StegoVeritas](https://github.com/bannsec/stegoVeritas) analysis engine by Michael
Bann and its contributors. See [upstream provenance](../UPSTREAM.md).
