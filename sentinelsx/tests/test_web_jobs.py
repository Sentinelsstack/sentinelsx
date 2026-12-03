"""Tests for the background job engine (sentinelsx.web.jobs)."""

from __future__ import annotations

import socket
import threading
import time
from unittest.mock import patch

import pytest

from sentinelsx.web import jobs as jobs_mod
from sentinelsx.web.jobs import Job, JobManager, run_cli_job


def wait_for(predicate, timeout=5.0, interval=0.02):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def make_manager(runner=None, workers=4):
    manager = JobManager(runner=runner, workers=workers)
    yield manager
    manager.shutdown()


# -- Job record ---------------------------------------------------------------


class TestJob:
    def test_new_job_defaults(self):
        job = Job("scan", ["scan", "--target", "127.0.0.1"])
        assert job.status == "queued"
        assert job.exit_code is None
        assert job.output == []
        assert job.cancel() is True
        assert job.status == "cancelled"

    def test_append_output_caps(self):
        job = Job("transform", ["transform"])
        with patch.object(jobs_mod, "MAX_OUTPUT_LINES", 3):
            job.append_output("a\nb\nc")
            job.append_output("d\ne")  # second chunk ignored (cap reached)
        assert job.output == ["a", "b", "c"]

    def test_cancel_running_job_waits_for_flag(self):
        job = Job("scan", ["scan"])
        job.mark_started()
        assert job.cancel() is False
        assert job.status == "running"
        with pytest.raises(jobs_mod._Cancelled):
            job.append_output("x")  # a running cancelled job aborts on write

    def test_snapshot_shape(self):
        job = Job("transform", ["transform", "Zm9v"])
        snap = job.snapshot()
        assert set(snap) == {
            "id",
            "command",
            "argv",
            "status",
            "exit_code",
            "error",
            "created_at",
            "started_at",
            "finished_at",
            "cancel_requested",
            "output",
        }


# -- manager execution ----------------------------------------------------------


class TestJobManager:
    def test_run_succeeds(self):
        manager = JobManager(
            runner=lambda job: job.append_output("done") or 0, workers=1
        )
        job = manager.start("transform", ["transform"])
        deadline = time.time() + 3
        while job.status not in jobs_mod.FINISHED_STATES and time.time() < deadline:
            time.sleep(0.02)
        assert job.status == "finished"
        assert job.exit_code == 0
        manager.shutdown()

    def test_run_failure_recorded(self):
        def boom(job):
            raise RuntimeError("exploded")

        manager = JobManager(runner=boom, workers=1)
        job = manager.start("scan", ["scan"])
        deadline = time.time() + 3
        while job.status not in jobs_mod.FINISHED_STATES and time.time() < deadline:
            time.sleep(0.02)
        assert job.status == "failed"
        assert job.exit_code == 1
        assert "RuntimeError: exploded" in job.error
        manager.shutdown()

    def test_queued_job_cancels(self):
        gate = threading_wait()
        manager = JobManager(
            runner=lambda job: (gate.wait(2), 0)[1],
            workers=1,  # one worker: second job stays queued
        )
        first = manager.start("scan", ["scan"])
        deadline = time.time() + 3
        while first.status != "running" and time.time() < deadline:
            time.sleep(0.02)

        second = manager.start("transform", ["transform"])
        assert second.cancel() is True
        assert second.status == "cancelled"

        gate.set()
        deadline = time.time() + 3
        while first.status not in jobs_mod.FINISHED_STATES and time.time() < deadline:
            time.sleep(0.02)
        manager.shutdown()

    def test_running_job_cancellation_aborts_writer(self):
        gate = threading_wait()
        manager = JobManager(
            runner=lambda job: (gate.wait(1), 0)[1],
            workers=1,
        )
        job = manager.start("scan", ["scan"])
        deadline = time.time() + 3
        while job.status != "running" and time.time() < deadline:
            time.sleep(0.02)
        job.cancel()
        # a running job flips to cancelled at the next writer hit
        with pytest.raises(jobs_mod._Cancelled):
            job.append_output("late write")
        gate.set()
        manager.shutdown()

    def test_history_cap(self):
        manager = JobManager(runner=lambda job: 0, workers=4)
        with patch.object(jobs_mod, "MAX_HISTORY", 5):
            for index in range(8):
                manager.start("transform", ["transform", str(index)])
            # Eviction only trims finished jobs, so wait for the workers to
            # drain before asserting the cap.
            deadline = time.time() + 5
            while time.time() < deadline:
                stats = manager.stats()
                if (
                    len(manager.list()) == 5
                    and stats["running"] == 0
                    and stats["queued"] == 0
                ):
                    break
                time.sleep(0.02)
        assert len(manager.list()) == 5
        assert manager.stats()["running"] == 0
        manager.shutdown()

    def test_history_cap_keeps_running_job(self):
        """A live job is never evicted, even past MAX_HISTORY."""
        release = threading.Event()

        def runner(job):
            release.wait(3.0)
            return 0

        manager = JobManager(runner=runner, workers=1)
        live = manager.start("scan", ["scan"])
        deadline = time.time() + 3
        while live.status != "running" and time.time() < deadline:
            time.sleep(0.02)

        with patch.object(jobs_mod, "MAX_HISTORY", 2):
            for index in range(5):
                manager.start("transform", ["transform", str(index)])
            assert manager.get(live.id) is live

        release.set()
        manager.shutdown()

    def test_queued_cancel_prevents_execution(self):
        """Cancelling a queued job stops the runner from ever seeing it."""
        release = threading.Event()
        ran: list[str] = []

        def runner(job):
            if job.command == "block":
                release.wait(3.0)
                return 0
            ran.append(job.id)
            return 0

        manager = JobManager(runner=runner, workers=1)
        blocker = manager.start("block", ["block"])
        deadline = time.time() + 3
        while blocker.status != "running" and time.time() < deadline:
            time.sleep(0.02)

        queued = manager.start("transform", ["transform"])
        assert manager.cancel(queued.id) is True

        release.set()
        deadline = time.time() + 3
        while queued.status not in jobs_mod.FINISHED_STATES and time.time() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)  # give a stray worker a chance to (wrongly) start it

        assert queued.status == "cancelled"
        assert queued.id not in ran
        manager.shutdown()

    def test_list_newest_first(self):
        code = iter(range(100))
        manager = JobManager(runner=lambda job: 0, workers=4)
        ids = [manager.start("transform", ["t", str(next(code))]).id for _ in range(4)]
        # wait briefly for them to be tracked
        assert manager.list()[0].id == ids[-1]
        manager.shutdown()

    def test_get_missing(self):
        manager = JobManager(runner=lambda job: 0, workers=1)
        assert manager.get("nope") is None
        assert manager.cancel("nope") is False
        manager.shutdown()


def threading_wait():
    import threading

    event = threading.Event()
    event.set_for_test = None
    return event


# -- real CLI runner through the manager ---------------------------------------


class TestRunCliJob:
    def test_transform_streaming(self):
        manager = JobManager(runner=run_cli_job, workers=1)
        job = manager.start("transform", ["transform", "--list"])
        deadline = time.time() + 5
        while job.status not in jobs_mod.FINISHED_STATES and time.time() < deadline:
            time.sleep(0.05)
        assert job.status == "finished"
        assert job.exit_code == 0
        text = "\n".join(job.output)
        assert len(text) > 0
        manager.shutdown()

    def test_unknown_option_exits_nonzero(self):
        manager = JobManager(runner=run_cli_job, workers=1)
        job = manager.start("transform", ["transform", "--not-a-flag"])
        deadline = time.time() + 5
        while job.status not in jobs_mod.FINISHED_STATES and time.time() < deadline:
            time.sleep(0.05)
        assert job.status == "finished"
        assert job.exit_code != 0
        manager.shutdown()


@pytest.fixture()
def shared_manager():
    jobs_mod.reset_manager()
    yield jobs_mod.get_job_manager()
    jobs_mod.get_job_manager().shutdown()
    jobs_mod.get_job_manager(force_new=True)


# -- Flask session/listener endpoints ---------------------------------------------


@pytest.fixture()
def exploit_only(shared_manager):
    """Isolate the process-wide exploit manager for endpoint tests."""
    import sentinelsx.modules.exploit as exp

    exp.reset_exploit_manager()
    yield exp.get_exploit_manager()
    exp.reset_exploit_manager()


class TestListenerEndpoints:
    @pytest.fixture()
    def client(self, exploit_only):
        from sentinelsx.web.server import create_app

        app = create_app()
        app.config["TESTING"] = True
        return app.test_client()

    def test_listener_status_default(self, client):
        data = client.get("/api/listener").get_json()
        assert set(data) == {
            "listening",
            "address",
            "active_sessions",
            "sessions_opened_total",
        }
        assert data["listening"] is False

    def test_listener_start_stop(self, client):
        res = client.post("/api/listener", json={"lhost": "127.0.0.1", "lport": 46471})
        assert res.status_code == 200
        assert res.get_json()["listening"] is True
        res = client.delete("/api/listener")
        assert res.get_json()["stopped"] is True
        assert client.get("/api/listener").get_json()["listening"] is False

    def test_listener_conflict_clean_error(self, client):
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 46472))
        blocker.listen(1)
        try:
            res = client.post(
                "/api/listener", json={"lhost": "127.0.0.1", "lport": 46472}
            )
            assert res.status_code == 400
            assert "cannot bind" in res.get_json()["error"]
        finally:
            blocker.close()

    def test_listener_bad_port(self, client):
        res = client.post("/api/listener", json={"lhost": "127.0.0.1", "lport": 0})
        assert res.status_code == 400
        res = client.post("/api/listener", json={"lhost": "127.0.0.1", "lport": "abc"})
        assert res.status_code == 400


class TestSessionEndpoints:
    @pytest.fixture()
    def client(self, exploit_only):
        from sentinelsx.web.server import create_app

        app = create_app()
        app.config["TESTING"] = True
        return app.test_client()

    def test_bind_connect_via_endpoint(self, client):
        bind = socket.socket()
        bind.bind(("127.0.0.1", 46474))
        bind.listen(1)
        accepted = []
        threading.Thread(
            target=lambda: accepted.append(bind.accept()[0]), daemon=True
        ).start()
        try:
            res = client.post(
                "/api/sessions",
                json={"action": "bind", "host": "127.0.0.1", "port": 46474},
            )
            assert res.status_code == 201
            data = res.get_json()
            sid = data["id"]
            assert data["origin"] == "bind"
            assert wait_for(lambda: bool(accepted))

            # detail + transcript
            detail = client.get(f"/api/session/{sid}").get_json()
            assert detail["peer"] == "127.0.0.1:46474"
            assert isinstance(detail["transcript"], list)

            # interact: script a response on the accepted socket
            accepted[0].sendall(b"")  # keep peer open; drive a command
            interact = client.post(
                f"/api/session/{sid}/run", json={"command": "id", "timeout": 0.5}
            ).get_json()
            assert "session_id" in interact

            # close
            res = client.post(f"/api/session/{sid}/close")
            assert res.get_json()["closed"] is True
        finally:
            accepted.clear()
            bind.close()

    def test_bind_connect_refused(self, client):
        res = client.post(
            "/api/sessions", json={"action": "bind", "host": "127.0.0.1", "port": 46479}
        )
        assert res.status_code == 400
        assert "cannot connect" in res.get_json()["error"]

    def test_session_missing_404(self, client):
        assert client.get("/api/session/4242").status_code == 404
        res = client.post("/api/session/4242/run", json={"command": "id"})
        assert res.status_code == 404

    def test_session_run_requires_command(self, client):
        res = client.post("/api/session/4242/run", json={"command": "  "})
        assert res.status_code == 400

    def test_reverse_session_via_endpoint(self, client):
        # start listener against a non-default port (singleton rebind)
        assert (
            client.post(
                "/api/listener", json={"lhost": "127.0.0.1", "lport": 46476}
            ).status_code
            == 200
        )
        with socket.create_connection(("127.0.0.1", 46476), timeout=3) as cb:
            cb.settimeout(3)  # keep the callback socket open during detection
            assert wait_for(lambda: len(client.get("/api/sessions").get_json()) == 1)
            sessions = client.get("/api/sessions").get_json()
            assert sessions[0]["origin"] == "reverse"
        client.delete("/api/listener")


class TestJobEndpoints:
    @pytest.fixture()
    def client(self, shared_manager):
        from sentinelsx.web.server import create_app

        app = create_app()
        app.config["TESTING"] = True
        return app.test_client()

    def _wait(self, client, job_id, timeout=10.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            res = client.get(f"/api/jobs/{job_id}")
            data = res.get_json()
            if data["status"] in jobs_mod.FINISHED_STATES:
                return data
            time.sleep(0.05)
        raise AssertionError("job did not finish in time")

    def test_submit_and_finish(self, client):
        res = client.post(
            "/api/jobs", json={"command": "transform", "options": {"list": True}}
        )
        assert res.status_code == 202
        data = res.get_json()
        assert data["status"] in ("queued", "running", "finished")
        assert data["argv"][0] == "transform"

        finished = self._wait(client, data["id"])
        assert finished["status"] == "finished"
        assert finished["exit_code"] == 0
        assert any("from_base64" in line for line in finished["output"])

    def test_rejects_unknown_command(self, client):
        res = client.post("/api/jobs", json={"command": "rm -rf /"})
        assert res.status_code == 400
        assert "unknown command" in res.get_json()["error"]

    def test_rejects_bad_validation(self, client):
        # scan requires --target in FORMS; build_argv raises ValueError -> 400
        res = client.post("/api/jobs", json={"command": "scan", "options": {}})
        assert res.status_code == 400
        assert "missing required" in res.get_json()["error"]

    def test_job_detail_and_list(self, client):
        res = client.post(
            "/api/jobs", json={"command": "transform", "options": {"list": True}}
        )
        job_id = res.get_json()["id"]
        self._wait(client, job_id)

        detail = client.get(f"/api/jobs/{job_id}")
        assert detail.status_code == 200
        assert detail.get_json()["id"] == job_id

        listed = client.get("/api/jobs")
        assert listed.status_code == 200
        assert any(j["id"] == job_id for j in listed.get_json())

    def test_missing_job_404(self, client):
        res = client.get("/api/jobs/deadbeef")
        assert res.status_code == 404
        res = client.post("/api/jobs/deadbeef/cancel")
        assert res.status_code == 404

    def test_cancel_missing_job_404_body(self, client):
        res = client.post("/api/jobs/deadbeef/cancel")
        assert "no such job" in res.get_json()["error"]

    def test_queued_job_cancelled_via_endpoint(self, client):
        release = threading.Event()

        def slow_runner(job):
            release.wait(3.0)
            return 0

        with patch.object(jobs_mod, "run_cli_job", slow_runner):
            # 1) fill both workers with blocked jobs, 2) third stays queued
            blockers = [
                client.post(
                    "/api/jobs",
                    json={"command": "transform", "options": {"list": True}},
                ).get_json()["id"]
                for _ in range(2)
            ]
            queued = client.post(
                "/api/jobs", json={"command": "transform", "options": {"list": True}}
            ).get_json()["id"]
            deadline = time.time() + 3
            while (
                client.get(f"/api/jobs/{queued}").get_json()["status"] != "queued"
                and time.time() < deadline
            ):
                time.sleep(0.02)

            res = client.post(f"/api/jobs/{queued}/cancel")
            release.set()
        assert res.status_code == 200
        assert client.get(f"/api/jobs/{queued}").get_json()["status"] == "cancelled"
        for job_id in blockers:
            client.post(f"/api/jobs/{job_id}/cancel")  # stop blocked workers
