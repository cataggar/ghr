#!/usr/bin/env python3
"""Tests for ci_gate.py. Run with ``python3 scripts/test_ci_gate.py``."""
from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from unittest import mock

import ci_gate

MACOS_ID = "native-build-and-test-macos"
MACOS_NAME = "Native build, unit tests & help (macos-15)"

# From run 51177514703, attempt 2: no runner was ever found. The jobs API says
# ``cancelled``, but ``needs`` said ``abandoned``.
NEVER_STARTED = {
    "name": MACOS_NAME,
    "status": "completed",
    "conclusion": "cancelled",
    "runner_id": 0,
    "runner_name": "",
    "steps": [],
}
# From run 24825269860, attempt 1, with the name changed: a job that ran for
# six hours and timed out. The API no longer lists its steps.
TIMED_OUT = NEVER_STARTED | {
    "runner_id": 1000009398,
    "runner_name": "GitHub Actions 1000009398",
}
SUCCEEDED = TIMED_OUT | {"conclusion": "success"}
FAILED = TIMED_OUT | {"conclusion": "failure"}
CANCELLED_WHILE_RUNNING = TIMED_OUT | {
    "steps": [{"name": "Set up job", "status": "completed", "conclusion": "success"}],
}
IN_PROGRESS = NEVER_STARTED | {"status": "in_progress", "conclusion": None}
OTHER_JOB = TIMED_OUT | {"name": "Cross-compile aarch64-macos", "conclusion": "success"}


def page(*jobs: dict) -> dict:
    return {"total_count": len(jobs), "jobs": list(jobs)}


def without(job: dict, key: str) -> dict:
    return {k: v for k, v in job.items() if k != key}


class GateTest(unittest.TestCase):
    def gate(self, macos: str | None, *attempts, **others: str) -> tuple[int, str]:
        """Run the gate in the last of ``attempts``. Each is an API response or
        a list of them, of which the last repeats. Exceptions are raised."""
        results = {"native-build-and-test": "success", "cross-compile": "success"}
        results |= {job_id.replace("_", "-"): result for job_id, result in others.items()}
        if macos is not None:
            results[MACOS_ID] = macos
        self.urls = []

        queues = [list(a) if isinstance(a, list) else [a] for a in attempts]

        def fetch(url: str):
            self.urls.append(url)
            queue = queues[int(url.split("/attempts/")[1].split("/")[0]) - 1]
            response = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(response, Exception):
                raise response
            return response

        env = {
            "NEEDS": json.dumps({k: {"result": v, "outputs": {}} for k, v in results.items()}),
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_REPOSITORY": "cataggar/ghr",
            "GITHUB_RUN_ID": "51177514703",
            "GITHUB_RUN_ATTEMPT": str(len(attempts)),
        }
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
            code = ci_gate.main(["ci_gate.py", MACOS_ID, MACOS_NAME], fetch, lambda _: None)
        return code, out.getvalue()

    def test_passes_without_the_api_when_everything_succeeded(self):
        self.assertEqual(self.gate("success", OSError("API is down"))[0], 0)
        self.assertEqual(self.urls, [])

    def test_passes_when_macos_never_got_a_runner(self):
        for result in ("abandoned", "cancelled"):
            with self.subTest(result):
                code, out = self.gate(result, page(OTHER_JOB, NEVER_STARTED))
                self.assertEqual(code, 0)
                self.assertIn("::warning", out)
        self.assertEqual(
            self.urls,
            [
                "https://api.github.com/repos/cataggar/ghr/actions/runs/51177514703"
                "/attempts/1/jobs?per_page=100&page=1"
            ],
        )

    def test_fails_when_macos_failed_or_was_skipped(self):
        for result in ("failure", "skipped", ""):
            with self.subTest(result):
                self.assertEqual(self.gate(result, page(NEVER_STARTED))[0], 1)

    def test_fails_when_macos_started_and_was_cancelled(self):
        for name, job in {
            "timed out": TIMED_OUT,
            "cancelled while running": CANCELLED_WHILE_RUNNING,
            "runner name only": TIMED_OUT | {"runner_id": 0},
            "runner id only": TIMED_OUT | {"runner_name": ""},
            "steps only": CANCELLED_WHILE_RUNNING | {"runner_id": 0, "runner_name": ""},
        }.items():
            with self.subTest(name):
                for result in ("abandoned", "cancelled"):
                    code, out = self.gate(result, page(job))
                    self.assertEqual(code, 1)
                    self.assertIn("it got a runner in attempt 1", out)

    def test_fails_when_the_state_cannot_be_determined(self):
        for name, response in {
            "API error": OSError("HTTP Error 503"),
            "unexpected body": {"message": "Not Found"},
            "job not listed": page(OTHER_JOB),
            "incomplete list": {"total_count": 2, "jobs": []},
            "two jobs with the name": page(NEVER_STARTED, NEVER_STARTED),
            "still running": page(IN_PROGRESS),
            "conclusion disagrees": page(NEVER_STARTED | {"conclusion": "failure"}),
            "skipped": page(NEVER_STARTED | {"conclusion": "skipped"}),
            "no runner_id": page(without(NEVER_STARTED, "runner_id")),
            "no runner_name": page(without(NEVER_STARTED, "runner_name")),
            "no steps": page(without(NEVER_STARTED, "steps")),
        }.items():
            with self.subTest(name):
                code, out = self.gate("cancelled", response)
                self.assertEqual(code, 1)
                self.assertIn("could not tell", out)
                self.assertEqual(len(self.urls), ci_gate.LOOKUP_TRIES)

    def test_retries_until_the_api_settles(self):
        for job, expected in ((NEVER_STARTED, 0), (TIMED_OUT, 1)):
            responses = [OSError("HTTP Error 502"), page(IN_PROGRESS), page(job)]
            self.assertEqual(self.gate("cancelled", responses)[0], expected)

    def test_reads_every_page(self):
        first = {"total_count": 2, "jobs": [OTHER_JOB]}
        second = {"total_count": 2, "jobs": [NEVER_STARTED]}
        self.assertEqual(self.gate("cancelled", [first, second])[0], 0)
        self.assertTrue(self.urls[1].endswith("&page=2"))

    def test_fails_when_the_job_list_is_incomplete(self):
        # The match on the first page may not be the only one.
        first = {"total_count": 3, "jobs": [OTHER_JOB, NEVER_STARTED]}
        empty = {"total_count": 3, "jobs": []}
        code, out = self.gate("cancelled", [first, empty] * ci_gate.LOOKUP_TRIES)
        self.assertEqual(code, 1)
        self.assertIn("listed only 2 of 3 jobs", out)
        self.assertIn("could not tell", out)

    def test_a_rerun_without_a_runner_uses_the_latest_real_result(self):
        none = NEVER_STARTED
        stopped = CANCELLED_WHILE_RUNNING
        for name, jobs, expected, reason in (
            ("no runner twice", (none, none), 0, "before it got a runner"),
            ("failure", (FAILED, none), 1, "attempt 1, and ended as failure"),
            ("failure, no runner", (FAILED, none, none), 1, "attempt 1, and ended as failure"),
            ("timed out", (TIMED_OUT, none), 1, "attempt 1, and ended as cancelled"),
            ("cancelled while running", (stopped, none), 1, "attempt 1, and ended as cancelled"),
            ("success", (SUCCEEDED, none), 0, "succeeded in attempt 1"),
            ("failure, success", (FAILED, SUCCEEDED, none), 0, "succeeded in attempt 2"),
            ("success, failure", (SUCCEEDED, FAILED, none), 1, "attempt 2, and ended as failure"),
        ):
            with self.subTest(name):
                code, out = self.gate("abandoned", *map(page, jobs))
                self.assertEqual(code, expected)
                self.assertIn(reason, out)

    def test_fails_when_an_earlier_attempt_is_unclear(self):
        for name, response in {
            "API error": OSError("HTTP Error 404"),
            "job not listed": page(OTHER_JOB),
            "failed without a runner": page(NEVER_STARTED | {"conclusion": "failure"}),
        }.items():
            with self.subTest(name):
                code, out = self.gate("cancelled", response, page(NEVER_STARTED))
                self.assertEqual(code, 1)
                self.assertIn("could not tell whether it got a runner in attempt 1", out)

    def test_fails_when_any_other_job_did_not_succeed(self):
        for macos in ("success", "abandoned"):
            for result in ("failure", "cancelled", "abandoned", "skipped"):
                with self.subTest(macos=macos, result=result):
                    code, out = self.gate(
                        macos, page(NEVER_STARTED), native_build_and_test=result
                    )
                    self.assertEqual(code, 1)
                    self.assertIn(f"::native-build-and-test: {result}", out)

    def test_fails_when_macos_is_not_in_needs(self):
        self.assertEqual(self.gate(None, page(NEVER_STARTED))[0], 1)


if __name__ == "__main__":
    unittest.main()
