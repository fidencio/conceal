#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Start a Kata workload with a digest-pinned image from a real registry."""

import argparse
import base64
import gzip
import json
import re
import subprocess
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--runtime-class", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--initdata", type=Path, help="owner-approved workload InitData TOML")
    expected = parser.add_mutually_exclusive_group(required=True)
    expected.add_argument("--marker", help="exact stdout line expected from the fixture image")
    expected.add_argument("--expect-pull-denial", help="regex for the expected kubelet pull denial")
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    if not re.fullmatch(r"[^/@\s]+/[^@\s]+@sha256:[0-9a-f]{64}", args.image):
        parser.error("--image must be an explicit registry reference pinned by digest")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        denial = re.compile(args.expect_pull_denial) if args.expect_pull_denial else None
    except re.error as error:
        parser.error(f"invalid pull denial regex: {error}")

    def kube(*command, input_data=None):
        return subprocess.check_output(
            ["kubectl", "--context", args.context, "-n", args.namespace,
             "--request-timeout=30s", *command],
            input=input_data, text=True, timeout=35,
        )

    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"generateName": "conceal-registry-e2e-"},
        "spec": {
            "runtimeClassName": args.runtime_class,
            "restartPolicy": "Never",
            "activeDeadlineSeconds": args.timeout,
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsUser": 65532, "runAsGroup": 65532,
                "supplementalGroupsPolicy": "Strict",
            },
            "containers": [{
                "name": "fixture",
                "image": args.image,
                "imagePullPolicy": "Always",
                "securityContext": {"allowPrivilegeEscalation": False},
            }],
        },
    }
    if args.initdata:
        try:
            data = args.initdata.read_bytes()
        except OSError as error:
            parser.error(f"reading workload InitData failed: {error}")
        if not data:
            parser.error("workload InitData is empty")
        pod["metadata"]["annotations"] = {
            "io.katacontainers.config.hypervisor.cc_init_data":
                base64.b64encode(gzip.compress(data, mtime=0)).decode("ascii"),
        }

    created = json.loads(kube("create", "-f", "-", "-o", "json", input_data=json.dumps(pod)))
    name = created["metadata"]["name"]
    uid = created["metadata"]["uid"]
    print(f"Registry test Pod {args.namespace}/{name} ({uid})", flush=True)
    deadline = time.monotonic() + args.timeout
    # Retain this uniquely named Pod and its events for inspection after the test.
    while time.monotonic() < deadline:
        current = json.loads(kube("get", "pod", name, "-o", "json"))
        if current["metadata"]["uid"] != uid:
            raise SystemExit("test Pod was replaced")
        phase = current["status"]["phase"]
        if denial:
            statuses = current["status"].get("containerStatuses", [])
            if any(entry["state"].get("running") or entry["state"].get("terminated")
                   for entry in statuses):
                raise SystemExit(f"{name} started even though the pull should have been denied")
            events = json.loads(kube("get", "events", "--field-selector",
                                     f"involvedObject.uid={uid},reason=Failed", "-o", "json"))
            if any(denial.search(event.get("message", "")) for event in events["items"]):
                print(f"Observed expected pull denial for {args.image}")
                return
        if phase == "Failed":
            raise SystemExit(f"{name} failed, inspect its Pod status and events")
        if phase == "Succeeded":
            output = kube("logs", name, "-c", "fixture")
            if args.marker not in output.splitlines():
                raise SystemExit(f"{name} ran without the expected fixture marker")
            print(f"Verified {args.image} on {current['spec']['nodeName']}")
            return
        time.sleep(3)
    raise SystemExit(f"{name} did not finish in {args.timeout} seconds, inspect its Pod events")


if __name__ == "__main__":
    main()
