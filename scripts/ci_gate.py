#!/usr/bin/env python3
"""
Decide whether the required ``Build & Test`` check passes.

Every job in the gate's ``needs`` must have succeeded, with one exception: the
macOS test job may instead have been cancelled because GitHub never found a
runner for it, which happens often (issue #276).

``needs.<job>.result`` is ``cancelled`` both in that case and when a job that
was already running is cancelled or times out, so this script asks the jobs API
which one happened. The gate fails unless the API clearly shows that the job
never got a runner.

Usage: ci_gate.py <macos-job-id> <macos-job-name>

The environment supplies ``NEEDS`` (``toJSON(needs)``), ``GITHUB_TOKEN`` with
``actions: read``, and the default ``GITHUB_*`` variables.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

LOOKUP_TRIES = 5
RETRY_SECONDS = 5


def fetch_json(url: str):
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def list_jobs(fetch) -> list[dict]:
    """Return every job of this attempt. After a partial rerun, that includes
    the jobs carried over from earlier attempts."""
    env = os.environ
    url = (
        f"{env['GITHUB_API_URL']}/repos/{env['GITHUB_REPOSITORY']}/actions/runs/"
        f"{env['GITHUB_RUN_ID']}/attempts/{env['GITHUB_RUN_ATTEMPT']}/jobs"
    )
    jobs: list[dict] = []
    page = 1
    while True:
        body = fetch(f"{url}?per_page=100&page={page}")
        jobs += body["jobs"]
        if not body["jobs"] or len(jobs) >= body["total_count"]:
            return jobs
        page += 1


def never_got_runner(jobs: list[dict], name: str) -> bool:
    """Say whether the cancelled job ``name`` never got a runner. Raise if the
    jobs do not settle it."""
    matches = [job for job in jobs if job["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"found {len(matches)} jobs named {name!r}")
    job = matches[0]
    if (job["status"], job["conclusion"]) != ("completed", "cancelled"):
        raise ValueError(f"job is {job['status']}/{job['conclusion']}")
    # Empty steps are not enough: a job that ran can also be listed without
    # its steps, for example after a timeout.
    return not job["runner_id"] and not job["runner_name"] and job["steps"] == []


def look_up(name: str, fetch, sleep) -> bool | None:
    """``never_got_runner``, or None if the API gives no usable answer."""
    for attempt in range(LOOKUP_TRIES):
        if attempt:
            sleep(RETRY_SECONDS)
        try:
            return never_got_runner(list_jobs(fetch), name)
        except Exception as error:
            print(f"Looking up {name!r}: {type(error).__name__}: {error}")
    return None


def main(argv: list[str], fetch=fetch_json, sleep=time.sleep) -> int:
    if len(argv) != 3:
        print("usage: ci_gate.py <macos-job-id> <macos-job-name>", file=sys.stderr)
        return 2
    macos_id, macos_name = argv[1], argv[2]
    needs = json.loads(os.environ["NEEDS"])

    errors = []
    if macos_id not in needs:
        errors.append(f"{macos_id} is not in the gate's needs")
    for job_id, need in needs.items():
        result = need["result"]
        print(f"{job_id}: {result}")
        if result == "success":
            continue
        if job_id != macos_id or result != "cancelled":
            errors.append(f"{job_id}: {result}")
            continue
        excused = look_up(macos_name, fetch, sleep)
        if excused:
            print(
                "::warning title=macOS tests did not run::"
                f"{macos_name} was cancelled before it got a runner"
            )
        elif excused is None:
            errors.append(f"{job_id}: cancelled, but could not tell whether it got a runner")
        else:
            errors.append(f"{job_id}: cancelled after it got a runner")

    for error in errors:
        print(f"::error title=Build & Test::{error}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
