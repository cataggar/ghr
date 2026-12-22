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

# From run 51177514703, attempt 2: no runner was ever found.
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
    def gate(self, macos: str | None, *responses, **others: str) -> tuple[int, str]:
        """Run the gate. The last response repeats, and exceptions are raised."""
        results = {"native-build-and-test": "success", "cross-compile": "success"}
        results |= {job_id.replace("_", "-"): result for job_id, result in others.items()}
        if macos is not None:
            results[MACOS_ID] = macos
        self.urls = []

        def fetch(url: str):
            self.urls.append(url)
            response = responses[min(len(self.urls), len(responses)) - 1]
            if isinstance(response, Exception):
                raise response
            return response

        env = {
            "NEEDS": json.dumps({k: {"result": v, "outputs": {}} for k, v in results.items()}),
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_REPOSITORY": "cataggar/ghr",
            "GITHUB_RUN_ID": "51177514703",
            "GITHUB_RUN_ATTEMPT": "2",
        }
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
            code = ci_gate.main(["ci_gate.py", MACOS_ID, MACOS_NAME], fetch, lambda _: None)
        return code, out.getvalue()

    def test_passes_without_the_api_when_everything_succeeded(self):
        self.assertEqual(self.gate("success", OSError("API is down"))[0], 0)
        self.assertEqual(self.urls, [])

    def test_passes_when_macos_never_got_a_runner(self):
        code, out = self.gate("cancelled", page(OTHER_JOB, NEVER_STARTED))
        self.assertEqual(code, 0)
        self.assertIn("::warning", out)
        self.assertEqual(
            self.urls,
            [
                "https://api.github.com/repos/cataggar/ghr/actions/runs/51177514703"
                "/attempts/2/jobs?per_page=100&page=1"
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
                code, out = self.gate("cancelled", page(job))
                self.assertEqual(code, 1)
                self.assertIn("after it got a runner", out)

    def test_fails_when_the_state_cannot_be_determined(self):
        for name, response in {
            "API error": OSError("HTTP Error 503"),
            "unexpected body": {"message": "Not Found"},
            "job not listed": page(OTHER_JOB),
            "two jobs with the name": page(NEVER_STARTED, NEVER_STARTED),
            "still running": page(IN_PROGRESS),
            "conclusion disagrees": page(NEVER_STARTED | {"conclusion": "failure"}),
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
        responses = OSError("HTTP Error 502"), page(IN_PROGRESS), page(NEVER_STARTED)
        self.assertEqual(self.gate("cancelled", *responses)[0], 0)
        responses = OSError("HTTP Error 502"), page(IN_PROGRESS), page(TIMED_OUT)
        self.assertEqual(self.gate("cancelled", *responses)[0], 1)

    def test_reads_every_page(self):
        first = {"total_count": 2, "jobs": [OTHER_JOB]}
        second = {"total_count": 2, "jobs": [NEVER_STARTED]}
        self.assertEqual(self.gate("cancelled", first, second)[0], 0)
        self.assertTrue(self.urls[1].endswith("&page=2"))

    def test_fails_when_any_other_job_did_not_succeed(self):
        for macos in ("success", "cancelled"):
            for result in ("failure", "cancelled", "skipped"):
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
