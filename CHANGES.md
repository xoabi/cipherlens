# Changes to the upstream project

See [UPSTREAM.md](UPSTREAM.md) for the base revision and original credits.

## 2026-12-10 · GitHub preparation

- Standardized package, CLI, installer, Docker, help, and logging names around CipherLens. The Python distribution retains the upstream dependency identifiers required to install compatible libraries.
- Consolidated setup and interpretation instructions, excluded local artifacts from Git and Docker, and updated project CI.
- Retained the original license and provenance in the source and distribution metadata.

## 2026-10-25 onward · CipherLens 1.0.0

- Added the portable CLI layer, streaming SHA-256 and byte entropy, bounded strings and signature hints, PNG trailer inspection, per-input batch handling, and JSON/HTML reports.
- Added a Flask GUI that runs the CLI with configured modules, live upload and analysis progress, cancellation, and per-input findings and artifacts.
- Updated native engine integration to restore the working directory after carving failures and continue through blank wordlist lines.
- Added portable analysis, web API, frontend, and native smoke tests.
