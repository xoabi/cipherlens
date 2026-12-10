"""Web API and actual CLI-worker integration tests."""

import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from website.app import create_app, validated_options

PNG = (b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x00IEND\xaeB`\x82" + b"PRIVATE TRAILER")


class OptionTests(unittest.TestCase):
    def test_default_runs_full_engine(self):
        quick, arguments = validated_options({})
        self.assertFalse(quick)
        self.assertNotIn("--quick", arguments)

    def test_explicit_quick_skips_original_engine(self):
        self.assertTrue(validated_options({"quick": True})[0])
        self.assertIn("--quick", validated_options({"quick": True})[1])

    def test_original_flags_and_bit_positions(self):
        quick, arguments = validated_options({"engine": {"meta": True, "extractLSB": True, "red": [0, 1], "blue": [0]}})
        self.assertFalse(quick)
        self.assertIn("-meta", arguments)
        self.assertEqual(arguments[arguments.index("-red") + 1:arguments.index("-blue")], ["0", "1"])

    def test_credentials_alone_enable_steghide(self):
        _, arguments = validated_options({"engine": {"password": "-unusual secret"}})
        self.assertIn("-password=-unusual secret", arguments)
        self.assertIn("-steghide", arguments)
        self.assertIn("-steghide", validated_options({}, has_wordlist=True)[1])
        self.assertIn("-steghide", validated_options({"engine": {"meta": True, "password": "secret"}})[1])

    def test_color_map_range_can_include_last_palette_entry(self):
        _, arguments = validated_options({"engine": {"colorMapRange": [0, 256]}})
        self.assertEqual(arguments[arguments.index("-colorMapRange") + 1:], ["0", "256"])
        with self.assertRaises(ValueError):
            validated_options({"engine": {"colorMap": [256]}})
        with self.assertRaises(ValueError):
            validated_options({"engine": {"colorMapRange": [256, 256]}})
        with self.assertRaises(ValueError):
            validated_options({"engine": {"colorMapRange": [15, 15]}})
        _, both = validated_options({"engine": {"colorMap": [2], "colorMapRange": [0, 16]}})
        self.assertIn("-colorMap", both)
        self.assertIn("-colorMapRange", both)

    def test_lsb_requires_both_extraction_and_channel_selection(self):
        for engine in ({"extractLSB": True}, {"red": [0]}, {"green": [1], "meta": True}):
            with self.subTest(engine=engine), self.assertRaises(ValueError):
                validated_options({"engine": engine})

    def test_rejects_arbitrary_commands_paths_and_invalid_values(self):
        for options in ({"command": "anything"}, {"engine": {"wordlist": "/etc/passwd"}},
                        {"engine": {"out": "/tmp"}}, {"quick": "true"}, {"scan_mib": True},
                        {"max_findings": 0}, {"engine": {"red": [8]}},
                        {"engine": {"colorMapRange": [15, 0]}},
                        {"quick": True, "engine": {"meta": True}}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                validated_options(options)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.app = create_app({"TESTING": True, "JOB_ROOT": str(self.root / "jobs"), "JOB_TIMEOUT": 10})
        self.client = self.app.test_client()
        self.store = self.app.extensions["cipherlens_jobs"]

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def submit(self, options=None, files=None, request_id=None, **kwargs):
        data = {
            "options": json.dumps({"quick": True} if options is None else options),
            "files": files or [(io.BytesIO(PNG), "image.png")],
        }
        if request_id:
            data["client_request_id"] = request_id
        return self.client.post("/api/jobs", data=data, content_type="multipart/form-data", **kwargs)

    def finished(self, job_id):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            job = self.client.get("/api/jobs/" + job_id).get_json()
            if job["status"] in {"completed", "failed", "cancelled"}:
                return job
            time.sleep(0.05)
        self.fail("CLI worker did not finish")

    def test_real_quick_scan_upload_report_artifacts_and_download(self):
        response = self.submit()
        self.assertEqual(response.status_code, 202, response.get_json())
        job = self.finished(response.get_json()["id"])
        self.assertEqual(job["status"], "completed", job["logs"])
        self.assertEqual(job["report"]["tool"], "CipherLens")
        self.assertEqual(job["report"]["files"][0]["png_trailing"]["size_bytes"], 15)
        self.assertIn("CipherLens | image.png", job["logs"])
        events_path = self.store.jobs[job["id"]]["directory"] / "events.jsonl"
        events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]
        self.assertIn("file_started", [event["event"] for event in events])
        self.assertIn("triage_completed", [event["event"] for event in events])
        self.assertIn("file_completed", [event["event"] for event in events])
        self.assertEqual(job["progress"]["completed_files"], 1)
        self.assertEqual({item["name"] for item in job["artifacts"]}, {"report.json", "report.html"})
        html = next(item for item in job["artifacts"] if item["name"] == "report.html")
        downloaded = self.client.get(html["url"])
        self.assertEqual(downloaded.status_code, 200)
        self.assertIn("attachment", downloaded.headers["Content-Disposition"])
        downloaded.close()
        image = self.client.get(job["uploads"][0]["url"])
        self.assertEqual(image.mimetype, "image/png")
        self.assertEqual(image.headers["X-Content-Type-Options"], "nosniff")
        image.close()
        self.assertEqual(len(self.client.get("/api/jobs").get_json()["jobs"]), 1)

    def test_full_scan_missing_engine_is_a_clear_error(self):
        with patch("website.app.load_engine", side_effect=RuntimeError("Install missing native engine")):
            response = self.submit(options={})
        self.assertEqual(response.status_code, 503)
        self.assertIn("Install", response.get_json()["error"])
        self.assertEqual(self.client.get("/api/jobs").get_json()["jobs"], [])

    def test_health_reports_dependency_state(self):
        with patch("website.app.load_engine", side_effect=RuntimeError("missing magic")):
            health = self.client.get("/api/health").get_json()
        self.assertFalse(health["engine_available"])
        self.assertIn("magic", health["engine_error"])
        self.assertEqual(health["max_upload_bytes"], 64 * 1024 * 1024)

    def test_invalid_request_no_input_and_invalid_json(self):
        self.assertEqual(self.client.post("/api/jobs", data={"options": "{}"}).status_code, 400)
        response = self.client.post("/api/jobs", data={"options": "not-json", "files": (io.BytesIO(b"x"), "x")})
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.get_json())

    def test_duplicate_filenames_remain_separate(self):
        job = self.finished(self.submit(files=[(io.BytesIO(b"first"), "same.txt"), (io.BytesIO(b"second"), "same.txt")]).get_json()["id"])
        self.assertEqual(job["status"], "completed", job["logs"])
        self.assertEqual(len(job["report"]["files"]), 2)
        self.assertNotEqual(job["uploads"][0]["url"], job["uploads"][1]["url"])
        self.assertNotEqual(job["report"]["files"][0]["sha256"], job["report"]["files"][1]["sha256"])
        self.assertEqual([item["input_id"] for item in job["uploads"]], ["001", "002"])
        self.assertEqual([item["input_id"] for item in job["report"]["files"]], ["001", "002"])
        self.assertEqual([item["status"] for item in job["uploads"]], ["completed", "completed"])
        self.assertEqual(job["progress"]["completed_files"], 2)
        self.assertEqual(job["progress"]["total_files"], 2)
        self.assertEqual(job["progress"]["stage"], "completed")
        events_path = self.store.jobs[job["id"]]["directory"] / "events.jsonl"
        events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]
        started = [event["path"] for event in events if event["event"] == "file_started"]
        self.assertEqual(len(started), 2)
        self.assertNotEqual(*started)

    def test_live_progress_and_artifacts_use_full_paths_for_same_named_files(self):
        with patch.object(self.store.executor, "submit"):
            response = self.submit(files=[(io.BytesIO(PNG), "same.png"), (io.BytesIO(PNG + b"SECOND"), "same.png")])
        job_id = response.get_json()["id"]
        job = self.store.jobs[job_id]
        job["status"] = "running"
        originals = [job["directory"] / upload["path"] for upload in job["uploads"]]
        first = {"path": str(originals[0]), "sha256": "first", "strings": [{"text": "FIRST"}]}
        second = {"path": str(originals[1]), "sha256": "second", "strings": [{"text": "SECOND"}]}
        self.store._event(job, {"event": "file_started", "path": str(originals[0]), "index": 1, "total": 2})
        self.store._event(job, {"event": "triage_completed", "path": str(originals[0]), "report": first})
        running = self.client.get("/api/jobs/" + job_id).get_json()
        self.assertEqual(running["progress"]["current_file_id"], "001")
        self.assertEqual(running["progress"]["current_file_index"], 1)
        self.assertEqual(running["progress"]["completed_files"], 0)
        self.assertEqual(running["uploads"][1]["status"], "queued")
        self.assertEqual(running["report"]["files"][0]["input_id"], "001")
        self.store._event(job, {"event": "file_completed", "path": str(originals[0]), "report": first, "status": "completed"})
        self.store._event(job, {"event": "file_started", "path": str(originals[1]), "index": 2, "total": 2})
        self.store._event(job, {"event": "triage_completed", "path": str(originals[1]), "report": second})
        for number, source in enumerate(originals, 1):
            output = job["directory"] / "results" / "deep" / f"output-{number}"
            self.store._event(job, {"event": "engine_started", "path": str(source), "output": str(output)})
            output.mkdir(parents=True)
            (output / "filter.png").write_bytes(PNG)
            (output / "extracted.txt").write_text(str(number))
            nested = output / "results"
            nested.mkdir()
            (nested / "report.json").write_text("{}")
        (job["directory"] / "results" / "report.json").write_text("{}")
        running = self.client.get("/api/jobs/" + job_id).get_json()
        self.assertEqual(running["progress"]["current_file_id"], "002")
        self.assertEqual(running["progress"]["current_file_index"], 2)
        self.assertEqual(running["progress"]["completed_files"], 1)
        self.assertEqual(running["report"]["files"][1]["deep_analysis"]["status"], "running")
        self.assertEqual([row["strings"][0]["text"] for row in running["report"]["files"]], ["FIRST", "SECOND"])
        artifacts = running["artifacts"]
        self.assertEqual(len([item for item in artifacts if item["input_id"] == "001"]), 3)
        self.assertEqual(len([item for item in artifacts if item["input_id"] == "002"]), 3)
        batch_report = next(item for item in artifacts if item["path"] == "results/report.json")
        self.assertEqual(batch_report["kind"], "report")
        self.assertIsNone(batch_report["input_id"])
        nested_reports = [item for item in artifacts if item["path"].endswith("/results/report.json")]
        self.assertTrue(all(item["kind"] == "file" and item["input_id"] for item in nested_reports))
        self.store._event(job, {"event": "file_completed", "path": str(originals[1]), "report": second, "status": "failed", "error": "native extraction failed"})
        self.store._event(job, {"event": "report_writing", "total": 2})
        running = self.client.get("/api/jobs/" + job_id).get_json()
        self.assertEqual(running["uploads"][0]["status"], "completed")
        self.assertEqual(running["uploads"][1]["status"], "failed")
        self.assertEqual(running["progress"]["completed_files"], 2)
        self.assertEqual(running["progress"]["failed_files"], 1)
        self.assertEqual(running["progress"]["stage"], "report")
        job["status"] = "failed"

    def test_partial_cli_failure_keeps_success_and_identifies_failed_second_input(self):
        with patch.object(self.store.executor, "submit") as pending:
            response = self.submit(files=[(io.BytesIO(PNG), "first.png"), (io.BytesIO(PNG), "second.png")])
        job_id = response.get_json()["id"]
        worker, job, inputs, arguments = pending.call_args.args
        inputs[1].unlink()
        worker(job, inputs, arguments)
        result = self.client.get("/api/jobs/" + job_id).get_json()
        self.assertEqual(result["status"], "failed", result["logs"])
        self.assertEqual(result["uploads"][0]["status"], "completed")
        self.assertEqual(result["uploads"][1]["status"], "failed")
        self.assertIn("does not exist", result["uploads"][1]["error"])
        self.assertEqual(result["report"]["files"][0]["input_id"], "001")
        self.assertEqual(result["progress"]["completed_files"], 2)
        self.assertEqual(result["progress"]["failed_files"], 1)

    def test_failed_first_input_remains_selectable_without_a_report_row(self):
        with patch.object(self.store.executor, "submit"):
            response = self.submit(files=[(io.BytesIO(PNG), "failed.png"), (io.BytesIO(PNG), "good.png")])
        job_id = response.get_json()["id"]
        job = self.store.jobs[job_id]
        job["status"] = "running"
        first, second = [str(job["directory"] / upload["path"]) for upload in job["uploads"]]
        self.store._event(job, {"event": "file_started", "path": first})
        self.store._event(job, {"event": "file_completed", "path": first, "status": "failed", "error": "cannot read input"})
        self.store._event(job, {"event": "file_started", "path": second})
        self.store._event(job, {"event": "triage_completed", "path": second, "report": {"path": second, "sha256": "good-hash"}})
        result = self.client.get("/api/jobs/" + job_id).get_json()
        self.assertEqual([upload["input_id"] for upload in result["uploads"]], ["001", "002"])
        self.assertEqual(result["uploads"][0]["status"], "failed")
        self.assertEqual(result["uploads"][0]["error"], "cannot read input")
        self.assertEqual([row["input_id"] for row in result["report"]["files"]], ["002"])
        self.assertEqual(result["report"]["errors"], [{"path": first, "error": "cannot read input"}])
        self.assertEqual(result["progress"]["current_file_id"], "002")
        self.assertEqual(result["progress"]["completed_files"], 1)
        job["status"] = "failed"

    def test_progress_reader_waits_for_complete_json_line(self):
        with patch.object(self.store.executor, "submit"):
            response = self.submit()
        job = self.store.jobs[response.get_json()["id"]]
        source = job["directory"] / job["uploads"][0]["path"]
        record = json.dumps({"event": "file_started", "path": str(source), "index": 1, "total": 1}).encode()
        sidecar = job["directory"] / "events.jsonl"
        sidecar.write_bytes(record[:20])
        self.store._read_events(job)
        self.assertEqual(job["uploads"][0]["status"], "queued")
        with sidecar.open("ab") as stream:
            stream.write(record[20:] + b"\n")
        self.store._read_events(job)
        self.assertEqual(job["uploads"][0]["status"], "running")
        self.assertEqual(job["progress"]["current_file_id"], "001")

    def exercise_stopped_worker(self, timeout=False):
        """A controlled native process allows deterministic running-stop checks."""
        with patch.object(self.store.executor, "submit") as pending:
            response = self.submit(files=[(io.BytesIO(PNG), "first.png"), (io.BytesIO(PNG), "second.png")])
        job_id = response.get_json()["id"]
        worker, job, inputs, arguments = pending.call_args.args
        if timeout:
            self.store.timeout = 0

        class RunningProcess:
            returncode = None
            stdout = io.StringIO("native analysis is running\n")

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                return self.returncode

        process = RunningProcess()

        def spawn(command, **kwargs):
            output = job["directory"] / "results" / "deep" / "first-output"
            events = [
                {"event": "file_started", "path": str(inputs[0]), "index": 1, "total": 2},
                {"event": "triage_completed", "path": str(inputs[0]), "report": {"path": str(inputs[0]), "sha256": "partial-hash", "strings": []}},
                {"event": "engine_started", "path": str(inputs[0]), "output": str(output)},
            ]
            Path(kwargs["env"]["CIPHERLENS_EVENT_FILE"]).write_text("\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8")
            if not timeout:
                cancelled = self.client.post(f"/api/jobs/{job_id}/cancel")
                self.assertEqual(cancelled.status_code, 200)
                self.assertTrue(cancelled.get_json()["cancel_requested"])
            return process

        def stop(running):
            running.returncode = -15

        with patch("website.app.subprocess.Popen", side_effect=spawn), patch("website.app.stop_process", side_effect=stop) as stopped:
            worker(job, inputs, arguments)
            stopped.assert_called_once_with(process)
        return self.client.get("/api/jobs/" + job_id).get_json()

    def test_running_cancel_preserves_partial_report_and_cancels_waiting_files(self):
        result = self.exercise_stopped_worker()
        self.assertEqual(result["status"], "cancelled")
        self.assertEqual([item["status"] for item in result["uploads"]], ["cancelled", "cancelled"])
        self.assertEqual(result["report"]["files"][0]["sha256"], "partial-hash")
        self.assertEqual(result["report"]["files"][0]["deep_analysis"]["status"], "cancelled")
        self.assertEqual(result["report"]["files"][0]["input_id"], "001")
        self.assertEqual(result["progress"]["completed_files"], 0)
        self.assertEqual(result["progress"]["stage"], "cancelled")
        self.assertIsNone(result["progress"]["current_file_id"])

    def test_timeout_fails_current_input_and_marks_remaining_not_analyzed(self):
        result = self.exercise_stopped_worker(timeout=True)
        self.assertEqual(result["status"], "failed")
        self.assertIn("time limit", result["error"])
        self.assertEqual([item["status"] for item in result["uploads"]], ["failed", "cancelled"])
        self.assertEqual(result["report"]["files"][0]["sha256"], "partial-hash")
        self.assertEqual(result["report"]["files"][0]["deep_analysis"]["status"], "failed")
        self.assertEqual(result["progress"]["completed_files"], 1)
        self.assertEqual(result["progress"]["failed_files"], 1)

    def test_original_names_cannot_escape_job_and_active_content_downloads(self):
        job = self.finished(self.submit(files=[(io.BytesIO(b"<svg onload='alert(1)'></svg>"), "../../payload.svg")]).get_json()["id"])
        self.assertEqual(job["status"], "completed", job["logs"])
        upload = job["uploads"][0]
        self.assertEqual(upload["name"], "payload.svg")
        response = self.client.get(upload["url"])
        self.assertIn("attachment", response.headers["Content-Disposition"])
        self.assertEqual(response.mimetype, "application/octet-stream")
        response.close()
        (self.root / "secret.txt").write_text("secret")
        response = self.client.get(f"/api/jobs/{job['id']}/files/../../secret.txt")
        self.assertEqual(response.status_code, 404)

    def test_cross_origin_and_foreign_host_are_rejected(self):
        response = self.submit(headers={"Origin": "https://example.invalid"})
        self.assertEqual(response.status_code, 403)
        response = self.client.get("/api/jobs", headers={"Host": "evil.invalid"})
        self.assertEqual(response.status_code, 403)

    def test_upload_limit_returns_json_413(self):
        self.app.config["MAX_CONTENT_LENGTH"] = 1000
        response = self.submit(files=[(io.BytesIO(b"A" * 2000), "large.bin")])
        self.assertEqual(response.status_code, 413)
        self.assertIn("error", response.get_json())

    def test_queued_job_can_be_cancelled_and_deleted(self):
        with patch.object(self.store.executor, "submit"):
            response = self.submit()
        job_id = response.get_json()["id"]
        self.assertEqual(self.client.delete("/api/jobs/" + job_id).status_code, 409)
        self.assertEqual(self.client.post(f"/api/jobs/{job_id}/cancel").get_json()["status"], "cancelled")
        cancelled = self.client.get("/api/jobs/" + job_id).get_json()
        self.assertEqual(cancelled["uploads"][0]["status"], "cancelled")
        self.assertEqual(cancelled["progress"]["stage"], "cancelled")
        self.assertEqual(cancelled["progress"]["completed_files"], 0)
        self.assertEqual(self.client.delete("/api/jobs/" + job_id).status_code, 200)
        self.assertFalse((self.root / "jobs" / job_id).exists())
        self.assertEqual(self.client.get("/api/jobs/" + job_id).status_code, 404)

    def test_upload_cancel_before_acceptance_prevents_a_job(self):
        request_id = str(uuid.uuid4())
        cancelled = self.client.post(f"/api/uploads/{request_id}/cancel")
        self.assertEqual(cancelled.status_code, 200)
        self.assertTrue(cancelled.get_json()["cancelled"])
        response = self.submit(request_id=request_id)
        self.assertEqual(response.status_code, 409)
        self.assertTrue(response.get_json()["cancelled"])
        self.assertEqual(self.client.get("/api/jobs").get_json()["jobs"], [])
        self.assertEqual(list((self.root / "jobs").iterdir()), [])

    def test_upload_cancel_after_acceptance_cancels_mapped_job(self):
        request_id = str(uuid.uuid4())
        with patch.object(self.store.executor, "submit"):
            response = self.submit(request_id=request_id)
        job_id = response.get_json()["id"]
        cancelled = self.client.post(f"/api/uploads/{request_id}/cancel").get_json()
        self.assertEqual(cancelled["job_id"], job_id)
        self.assertEqual(self.client.get("/api/jobs/" + job_id).get_json()["status"], "cancelled")

    def test_upload_cancel_while_saving_never_enqueues_or_retains_files(self):
        from werkzeug.datastructures import FileStorage
        request_id = str(uuid.uuid4())
        save = FileStorage.save

        def save_then_cancel(upload, destination, buffer_size=16384):
            save(upload, destination, buffer_size)
            self.store.cancel_upload(request_id)

        with patch.object(FileStorage, "save", save_then_cancel), patch.object(self.store.executor, "submit") as submit:
            response = self.submit(request_id=request_id)
        self.assertEqual(response.status_code, 409)
        self.assertTrue(response.get_json()["cancelled"])
        submit.assert_not_called()
        self.assertEqual(self.store.pending_uploads, 0)
        self.assertEqual(list((self.root / "jobs").iterdir()), [])

    def test_invalid_upload_request_ids_rejected(self):
        self.assertEqual(self.client.post("/api/uploads/not-a-uuid/cancel").status_code, 400)
        self.assertEqual(self.submit(request_id="not-a-uuid").status_code, 400)


if __name__ == "__main__":
    unittest.main()
