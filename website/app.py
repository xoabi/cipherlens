"""Local web interface which runs the real CipherLens command in a worker."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlsplit
import uuid

try:
    from flask import Flask, abort, jsonify, request, send_file
except ImportError as error:
    raise SystemExit('The web interface needs Flask. Install it with: python -m pip install -e ".[web]"') from error
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from cipherlens import __version__
from cipherlens.analysis import new_report
from cipherlens.cli import ENGINE_SWITCHES, ENGINE_VALUES, load_engine

TERMINAL = {"completed", "failed", "cancelled"}
LOG_LIMIT = 100_000
UPLOAD_LIMIT = 64 * 1024 * 1024


def validated_options(raw, has_wordlist=False):
    """Translate structured form options to a validated, shell-free argv list."""
    if not isinstance(raw, dict):
        raise ValueError("Analysis options must be a JSON object")
    allowed = {"quick", "scan_mib", "min_string", "max_findings", "engine"}
    if set(raw) - allowed:
        raise ValueError("Unknown analysis option")
    quick = raw.get("quick", False)
    if not isinstance(quick, bool):
        raise ValueError("quick must be true or false")
    arguments = ["--quick"] if quick else []
    for name, default, maximum in (("scan_mib", 16, 512), ("min_string", 6, 1024), ("max_findings", 100, 10000)):
        value = raw.get(name, default)
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f"{name} must be an integer from 1 to {maximum}")
        arguments.extend(["--" + name.replace("_", "-"), str(value)])
    engine = raw.get("engine", {})
    if not isinstance(engine, dict):
        raise ValueError("engine options must be a JSON object")
    allowed_engine = {flag[1:] for flag in ENGINE_SWITCHES} | {flag[1:] for flag in ENGINE_VALUES} - {"wordlist"}
    if set(engine) - allowed_engine:
        raise ValueError("Unknown engine option; upload wordlists using the file picker")
    active = has_wordlist
    for flag in ENGINE_SWITCHES:
        name = flag[1:]
        if name in engine:
            if not isinstance(engine[name], bool):
                raise ValueError(f"{name} must be true or false")
            if engine[name]:
                active = True
                arguments.append(flag)
    for name in ("password", "colorMap", "colorMapRange", "red", "green", "blue", "alpha"):
        if name not in engine:
            continue
        value = engine[name]
        if name == "password":
            if not isinstance(value, str) or len(value) > 4096 or "\x00" in value:
                raise ValueError("Password must be text of at most 4096 characters")
            active = True
            # '=' preserves passwords beginning with '-' through argparse.
            arguments.append("-password=" + value)
            continue
        if not isinstance(value, list) or any(type(item) is not int for item in value):
            raise ValueError(f"{name} must be a list of integer indexes")
        maximum = 256 if name == "colorMapRange" else 255 if name == "colorMap" else 7
        if any(item < 0 or item > maximum for item in value):
            raise ValueError(f"{name} indexes must be between 0 and {maximum}")
        if name == "colorMapRange" and (len(value) != 2 or value[0] >= value[1]):
            raise ValueError("colorMapRange requires start strictly below the exclusive end index")
        if name == "colorMapRange" and value[0] > 255:
            raise ValueError("colorMapRange start must be between 0 and 255 (end is exclusive)")
        if name in {"red", "green", "blue", "alpha"} and not value:
            raise ValueError(f"{name} needs at least one bit index")
        if len(value) > 256:
            raise ValueError("Too many indexes")
        active = True
        arguments.append("-" + name)
        arguments.extend(str(item) for item in value)
    channel_bits = any(engine.get(name) for name in ("red", "green", "blue", "alpha"))
    if engine.get("extractLSB") and not channel_bits:
        raise ValueError("LSB extraction requires at least one channel and bit index")
    if channel_bits and not engine.get("extractLSB"):
        raise ValueError("Channel bit indexes require LSB extraction to be enabled")
    if ("password" in engine or has_wordlist) and "-steghide" not in arguments:
        arguments.append("-steghide")
    if quick and active:
        raise ValueError("Quick scan cannot include original-engine modules, passwords, or a wordlist")
    return quick, arguments


def stop_process(process):
    """Stop the CLI and native child processes that belong to its process group."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()


def image_type(path):
    """Only allow known raster types to be displayed inline, never HTML/SVG."""
    with path.open("rb") as source:
        header = source.read(16)
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if header.startswith(b"BM"):
        return "image/bmp"
    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "image/webp"
    return None


class JobStore:
    def __init__(self, root, timeout):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.jobs = {}
        self.cancelled_uploads = {}
        self.request_jobs = {}
        self.pending_uploads = 0
        self.lock = threading.RLock()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cipherlens-analysis")

    def _log(self, job, message):
        with self.lock:
            job["logs"] = (job["logs"] + message)[-LOG_LIMIT:]

    @staticmethod
    def _path_key(path):
        return os.path.normcase(str(Path(path).resolve()))

    def _input(self, job, path):
        try:
            input_id = job["input_paths"].get(self._path_key(path))
        except (TypeError, ValueError, OSError):
            return None
        return next((item for item in job["uploads"] if item["input_id"] == input_id), None)

    def _progress(self, job):
        progress = job["progress"]
        progress["completed_files"] = sum(item["status"] in {"completed", "failed"} for item in job["uploads"])
        progress["failed_files"] = sum(item["status"] == "failed" for item in job["uploads"])
        if job["status"] in TERMINAL:
            progress.update(stage=job["status"], current_file_id=None, current_file_name=None,
                            current_file_index=None, current_step=None)

    def _output_root(self, job, item, output):
        try:
            path = Path(output).resolve()
            if (job["directory"] / "results").resolve() in path.parents:
                job["output_roots"][item["input_id"]] = path
        except (TypeError, ValueError, OSError):
            pass

    def _report_item(self, job, upload, report_item):
        if not isinstance(report_item, dict):
            return
        item = dict(report_item, input_id=upload["input_id"])
        if isinstance(item.get("deep_analysis"), dict):
            self._output_root(job, upload, item["deep_analysis"].get("output"))
        job["file_reports"][upload["input_id"]] = item
        if job["report"] is None:
            job["report"] = new_report()
        job["report"]["files"] = [job["file_reports"][entry["input_id"]] for entry in job["uploads"]
                                  if entry["input_id"] in job["file_reports"]]

    def _final_report(self, job, report):
        """Associate every report record using its full source path, never basename."""
        if not isinstance(report, dict) or not isinstance(report.get("files"), list):
            raise ValueError("Invalid CLI report format")
        job["report"] = report
        for item in report["files"]:
            upload = self._input(job, item.get("path"))
            item["input_id"] = upload["input_id"] if upload else None
            if upload is None:
                continue
            job["file_reports"][upload["input_id"]] = item
            engine = item.get("deep_analysis", {})
            if isinstance(engine, dict):
                self._output_root(job, upload, engine.get("output"))
            if upload["status"] not in {"completed", "failed", "cancelled"}:
                upload["status"] = "failed" if engine.get("status") == "failed" else "completed"
                upload["error"] = engine.get("error") if upload["status"] == "failed" else None
        for error in report.get("errors", []):
            upload = self._input(job, error.get("path"))
            if upload:
                upload.update(status="failed", error=str(error.get("error", "Analysis failed")))

    def _event(self, job, event):
        if not isinstance(event, dict):
            return
        upload = self._input(job, event.get("path"))
        kind = event.get("event")
        with self.lock:
            if kind == "report_writing":
                job["progress"].update(stage="report", current_file_id=None, current_file_name=None,
                                       current_file_index=None, current_step="report")
            if upload:
                if kind == "file_started":
                    upload.update(status="running", error=None)
                    job["progress"].update(stage="analysis", current_file_id=upload["input_id"],
                                           current_file_name=upload["name"],
                                           current_file_index=job["uploads"].index(upload) + 1,
                                           current_step="triage")
                elif kind == "engine_started":
                    self._output_root(job, upload, event.get("output"))
                    if upload["input_id"] in job["file_reports"]:
                        item = dict(job["file_reports"][upload["input_id"]])
                        item["deep_analysis"] = {"status": "running", "output": event.get("output")}
                        self._report_item(job, upload, item)
                    job["progress"]["current_step"] = "engine"
                elif kind in {"triage_completed", "file_completed"}:
                    self._report_item(job, upload, event.get("report"))
                    if kind == "file_completed":
                        state = event.get("status")
                        upload.update(status=state if state in {"completed", "failed"} else "failed",
                                      error=event.get("error"))
                        if upload["status"] == "failed":
                            if job["report"] is None:
                                job["report"] = new_report()
                            error = {"path": str(job["directory"] / upload["path"]),
                                     "error": upload["error"] or "Analysis failed"}
                            if error not in job["report"]["errors"]:
                                job["report"]["errors"].append(error)
                        if job["progress"]["current_file_id"] == upload["input_id"]:
                            job["progress"].update(current_file_id=None, current_file_name=None,
                                                   current_file_index=None, current_step=None)
            self._progress(job)

    def _read_events(self, job):
        """Read complete JSONL records; retain a partial final line for the next poll."""
        try:
            with (job["directory"] / "events.jsonl").open("rb") as source:
                source.seek(job["event_offset"])
                block = source.read()
                job["event_offset"] += len(block)
        except OSError:
            return
        lines = (job["event_pending"] + block).split(b"\n")
        job["event_pending"] = lines.pop()
        for line in lines:
            try:
                self._event(job, json.loads(line.decode("utf-8")))
            except (ValueError, UnicodeError, TypeError):
                # A malformed optional progress record must not fail real analysis.
                continue

    def _finish_inputs(self, job):
        with self.lock:
            unresolved = [item for item in job["uploads"] if item["status"] in {"queued", "running"}]
            if unresolved and job["status"] == "completed":
                job.update(status="failed", error="The CLI did not return a result for every input")
            for upload in unresolved:
                if job["status"] == "cancelled":
                    upload.update(status="cancelled", error="Analysis cancelled")
                elif upload["status"] == "queued" and job.get("timed_out"):
                    upload.update(status="cancelled", error="Not analyzed because the batch reached its time limit")
                else:
                    upload.update(status="failed", error=job["error"] or "No analysis result was returned")
                item = job["file_reports"].get(upload["input_id"])
                if item and isinstance(item.get("deep_analysis"), dict) and item["deep_analysis"].get("status") == "running":
                    item = dict(item)
                    item["deep_analysis"] = dict(item["deep_analysis"], status=upload["status"], error=upload["error"])
                    self._report_item(job, upload, item)
            self._progress(job)

    def run(self, job, inputs, arguments):
        with self.lock:
            if job["status"] == "cancelled":
                return
            job["status"] = "running"
            job["progress"]["stage"] = "analysis"
        output = job["directory"] / "results"
        command = [sys.executable, "-u", "-m", "cipherlens"] + [str(path) for path in inputs]
        command += ["--out", str(output)] + arguments
        process = None
        failure = None
        try:
            environment = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
            environment["CIPHERLENS_EVENT_FILE"] = str(job["directory"] / "events.jsonl")
            package_parent = str(Path(__file__).resolve().parent.parent)
            environment["PYTHONPATH"] = package_parent + os.pathsep + environment.get("PYTHONPATH", "")
            kwargs = {"start_new_session": True} if os.name != "nt" else {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
            process = subprocess.Popen(command, cwd=str(job["directory"]), stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                                       env=environment, **kwargs)
            with self.lock:
                job["process"] = process

            def read_logs():
                for line in iter(process.stdout.readline, ""):
                    self._log(job, line)
                process.stdout.close()

            reader = threading.Thread(target=read_logs, daemon=True)
            reader.start()
            start = time.monotonic()
            while process.poll() is None:
                self._read_events(job)
                if job["cancel_requested"]:
                    stop_process(process)
                    break
                if time.monotonic() - start > self.timeout:
                    failure = f"Analysis exceeded the {self.timeout:g}-second time limit"
                    job["timed_out"] = True
                    stop_process(process)
                    break
                time.sleep(0.1)
            process.wait()
            reader.join(timeout=3)
            self._read_events(job)
            report_path = output / "report.json"
            if report_path.is_file():
                try:
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    with self.lock:
                        self._final_report(job, report)
                except (ValueError, OSError) as error:
                    failure = f"Could not read the analysis report: {error}"
            with self.lock:
                job["exit_code"] = process.returncode
                if job["cancel_requested"]:
                    job["status"] = "cancelled"
                    job["error"] = "Analysis cancelled"
                elif failure or process.returncode:
                    job["status"] = "failed"
                    job["error"] = failure or f"CipherLens exited with code {process.returncode}; see the analysis log"
                else:
                    job["status"] = "completed"
        except Exception as error:
            if process is not None:
                stop_process(process)
            with self.lock:
                job["status"] = "cancelled" if job["cancel_requested"] else "failed"
                job["error"] = str(error)
            self._log(job, f"\nAnalysis error: {error}\n")
        finally:
            self._finish_inputs(job)
            with self.lock:
                job.pop("process", None)

    def cancel(self, job):
        with self.lock:
            if job["status"] in TERMINAL:
                return
            job["cancel_requested"] = True
            if job["status"] == "queued":
                job["status"] = "cancelled"
                job["error"] = "Analysis cancelled before starting"
                self._finish_inputs(job)

    def cancel_upload(self, request_id):
        with self.lock:
            now = time.monotonic()
            self.cancelled_uploads = {key: timestamp for key, timestamp in self.cancelled_uploads.items()
                                      if now - timestamp < 3600}
            if len(self.cancelled_uploads) >= 512:
                oldest = min(self.cancelled_uploads, key=self.cancelled_uploads.get)
                del self.cancelled_uploads[oldest]
            self.cancelled_uploads[request_id] = now
            job_id = self.request_jobs.get(request_id)
            job = self.jobs.get(job_id)
            if job:
                self.cancel(job)
            return job_id

    def close(self):
        for job in list(self.jobs.values()):
            self.cancel(job)
        self.executor.shutdown(wait=True)


def create_app(config=None):
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config.update(JOB_ROOT=str(Path(__file__).resolve().parent / ".jobs"), JOB_TIMEOUT=1800,
                      MAX_CONTENT_LENGTH=UPLOAD_LIMIT, ALLOWED_HOSTS={"localhost", "127.0.0.1", "::1"})
    if config:
        app.config.update(config)
    store = JobStore(app.config["JOB_ROOT"], app.config["JOB_TIMEOUT"])
    app.extensions["cipherlens_jobs"] = store
    engine_cache = {"checked": 0, "error": None, "available": False, "native_tools": {}, "warnings": []}

    def engine_status():
        if time.monotonic() - engine_cache["checked"] > 5:
            try:
                load_engine()
                native_tools = {name: shutil.which(name) is not None for name in ("exiftool", "7z", "foremost", "steghide")}
                missing = [name for name in ("exiftool", "7z", "foremost") if not native_tools[name]]
                warnings = [] if native_tools["steghide"] else ["Steghide is not installed; its extraction module is unavailable."]
                try:
                    import libxmp.utils  # noqa: F401 - native Exempi loading check
                except Exception:
                    missing.append("libexempi")
                if missing:
                    warnings.append("Missing native dependencies: " + ", ".join(missing) + ". Some original modules may fail; run cipherlens-install-deps in the environment serving this website.")
                engine_cache.update(available=True, error=None, native_tools=native_tools, warnings=warnings)
            except Exception as error:
                engine_cache.update(available=False, error=str(error),
                                    native_tools={name: shutil.which(name) is not None for name in ("exiftool", "7z", "foremost", "steghide")}, warnings=[])
            engine_cache["checked"] = time.monotonic()
        return engine_cache["available"], engine_cache["error"]

    def lookup(job_id):
        with store.lock:
            job = store.jobs.get(job_id)
        if job is None:
            abort(404, description="Analysis job not found")
        return job

    def file_info(job, path, name=None, input_id=None):
        relative = path.relative_to(job["directory"]).as_posix()
        try:
            kind = "image" if image_type(path) else "file"
            if path.name in {"report.json", "report.html"} and path.parent == job["directory"] / "results":
                kind = "report"
            if input_id is None and kind != "report":
                with store.lock:
                    roots = list(job["output_roots"].items())
                resolved = path.resolve()
                input_id = next((key for key, root in roots if root == resolved or root in resolved.parents), None)
            return {"name": name or path.name, "path": relative, "kind": kind,
                    "size": path.stat().st_size, "input_id": input_id,
                    "url": f"/api/jobs/{job['id']}/files/" + quote(relative, safe="/")}
        except OSError:
            return None

    def payload(job, detailed=True):
        with store.lock:
            result = {key: job.get(key) for key in ("id", "status", "created_at", "exit_code", "error", "cancel_requested")}
            result["uploads"] = copy.deepcopy(job["uploads"])
            result["progress"] = dict(job["progress"])
            if detailed:
                result["logs"] = job["logs"]
                result["report"] = copy.deepcopy(job["report"])
        if detailed:
            artifacts = []
            output = job["directory"] / "results"
            if output.exists():
                for path in sorted(output.rglob("*")):
                    if path.is_file() and not path.is_symlink() and job["directory"] in path.resolve().parents:
                        info = file_info(job, path)
                        if info:
                            artifacts.append(info)
            result["artifacts"] = artifacts
        return result

    @app.before_request
    def local_requests_only():
        try:
            hostname = urlsplit("http://" + request.host).hostname
        except ValueError:
            abort(400, description="Invalid host")
        if hostname not in app.config["ALLOWED_HOSTS"]:
            abort(403, description="This server accepts local requests only")
        if request.method in {"POST", "PUT", "DELETE", "PATCH"}:
            origin = request.headers.get("Origin")
            if origin and origin != request.host_url.rstrip("/"):
                abort(403, description="Cross-origin changes are not allowed")
            if request.headers.get("Sec-Fetch-Site") == "cross-site":
                abort(403, description="Cross-site changes are not allowed")

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' blob: data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    @app.errorhandler(Exception)
    def unexpected_error(error):
        app.logger.exception("CipherLens web request failed")
        return jsonify(error="The server could not complete this request; check the server terminal"), 500

    @app.route("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/health")
    def health():
        available, error = engine_status()
        return jsonify(version=__version__, engine_available=available, engine_error=error,
                       max_upload_bytes=app.config["MAX_CONTENT_LENGTH"],
                       native_tools=engine_cache["native_tools"], warnings=engine_cache["warnings"])

    @app.get("/api/jobs")
    def jobs():
        with store.lock:
            current = sorted(store.jobs.values(), key=lambda job: job["created_at"], reverse=True)
        return jsonify(jobs=[payload(job, detailed=False) for job in current])

    @app.post("/api/jobs")
    def start_job():
        try:
            options = json.loads(request.form.get("options", "{}"))
            wordlist = request.files.get("wordlist")
            has_wordlist = bool(wordlist and wordlist.filename)
            quick, arguments = validated_options(options, has_wordlist)
            request_id = request.form.get("client_request_id")
            request_id = str(uuid.UUID(request_id)) if request_id else None
        except (ValueError, TypeError) as error:
            abort(400, description=str(error))
        uploads = [item for item in request.files.getlist("files") if item.filename]
        if not uploads:
            abort(400, description="Choose at least one input file")
        if len(uploads) > 32:
            abort(400, description="Choose no more than 32 files in one analysis")
        if not quick:
            available, error = engine_status()
            if not available:
                return jsonify(error=error or "The original analysis engine is unavailable", engine_available=False), 503
        with store.lock:
            if request_id in store.cancelled_uploads:
                return jsonify(error="Upload cancelled", cancelled=True), 409
            if request_id in store.request_jobs:
                return jsonify(payload(store.jobs[store.request_jobs[request_id]])), 200
            if sum(job["status"] not in TERMINAL for job in store.jobs.values()) + store.pending_uploads >= 8:
                abort(429, description="The analysis queue is full; wait for an existing job to finish")
            store.pending_uploads += 1
        job_id = uuid.uuid4().hex
        directory = store.root / job_id
        job = {"id": job_id, "status": "queued", "created_at": datetime.now(timezone.utc).isoformat(),
               "exit_code": None, "error": None, "logs": "", "report": None, "uploads": [],
               "directory": directory, "cancel_requested": False, "request_id": request_id,
               "input_paths": {}, "output_roots": {}, "file_reports": {},
               "event_offset": 0, "event_pending": b"", "timed_out": False,
               "progress": {"stage": "queued", "total_files": len(uploads), "completed_files": 0,
                            "failed_files": 0, "current_file_id": None, "current_file_name": None,
                            "current_file_index": None, "current_step": None}}
        inputs = []
        try:
            directory.mkdir()
            for number, upload in enumerate(uploads, 1):
                name = secure_filename(upload.filename)[:160] or "input.bin"
                destination = directory / "inputs" / f"{number:03d}" / name
                destination.parent.mkdir(parents=True)
                upload.save(destination)
                inputs.append(destination)
                input_id = f"{number:03d}"
                info = file_info(job, destination, upload.filename.replace("\\", "/").split("/")[-1], input_id)
                info.update(stored_name=name, status="queued", error=None)
                job["uploads"].append(info)
                job["input_paths"][store._path_key(destination)] = input_id
            if has_wordlist:
                destination = directory / "wordlist" / (secure_filename(wordlist.filename)[:160] or "words.txt")
                destination.parent.mkdir()
                wordlist.save(destination)
                arguments.extend(["-wordlist", str(destination)])
        except Exception:
            if directory.exists():
                shutil.rmtree(directory)
            with store.lock:
                store.pending_uploads -= 1
            raise
        with store.lock:
            store.pending_uploads -= 1
            cancelled = request_id in store.cancelled_uploads
            if not cancelled:
                store.jobs[job_id] = job
                if request_id:
                    store.request_jobs[request_id] = job_id
        if cancelled:
            shutil.rmtree(directory)
            return jsonify(error="Upload cancelled", cancelled=True), 409
        store.executor.submit(store.run, job, inputs, arguments)
        return jsonify(payload(job)), 202

    @app.get("/api/jobs/<job_id>")
    def job_status(job_id):
        return jsonify(payload(lookup(job_id)))

    @app.post("/api/jobs/<job_id>/cancel")
    def cancel(job_id):
        job = lookup(job_id)
        store.cancel(job)
        return jsonify(payload(job))

    @app.post("/api/uploads/<request_id>/cancel")
    def cancel_upload(request_id):
        try:
            request_id = str(uuid.UUID(request_id))
        except ValueError:
            abort(400, description="Invalid upload request identifier")
        job_id = store.cancel_upload(request_id)
        response = {"cancelled": True}
        if job_id:
            response["job_id"] = job_id
        return jsonify(response)

    @app.delete("/api/jobs/<job_id>")
    def delete(job_id):
        job = lookup(job_id)
        if job["status"] not in TERMINAL:
            abort(409, description="Cancel the analysis and wait for it to stop before deleting it")
        # This exact directory is server-created beneath JOB_ROOT; never use a client path.
        directory = job["directory"].resolve()
        if directory.parent != store.root:
            abort(400, description="Invalid job directory")
        shutil.rmtree(directory)
        with store.lock:
            del store.jobs[job_id]
            if job.get("request_id"):
                store.request_jobs.pop(job["request_id"], None)
        return jsonify(deleted=True)

    @app.get("/api/jobs/<job_id>/files/<path:filename>")
    def job_file(job_id, filename):
        job = lookup(job_id)
        path = (job["directory"] / filename).resolve()
        if job["directory"] not in path.parents or not path.is_file():
            abort(404, description="Analysis file not found")
        mime = image_type(path)
        download = request.args.get("download") == "1" or mime is None
        return send_file(path, mimetype=mime or "application/octet-stream", as_attachment=download,
                         download_name=path.name, conditional=True)

    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the local CipherLens web interface")
    parser.add_argument("--host", choices=["127.0.0.1", "localhost", "::1"], default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent / ".jobs")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    app = create_app({"JOB_ROOT": str(args.data_dir)})
    print(f"CipherLens web interface: http://{args.host}:{args.port}", flush=True)
    try:
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False, threaded=True)
    finally:
        app.extensions["cipherlens_jobs"].close()


if __name__ == "__main__":
    main()
