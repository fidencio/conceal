#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check out the exact integration revisions into a new source workspace."""

import argparse
import json
import pathlib
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=pathlib.Path)
    parser.add_argument(
        "--release", action="store_true",
        help="check out the published release commits with integration changes already applied",
    )
    parser.add_argument(
        "--publisher-verification", action="store_true",
        help="apply the matching Kata and guest-components publisher verification changes",
    )
    parser.add_argument(
        "--kata-deploy", action="store_true",
        help="apply the Conceal Job-mode and dependent worker chart integration",
    )
    parser.add_argument(
        "--external-trustee", action="store_true",
        help="use upstream Trustee with only the external resource routing patch",
    )
    args = parser.parse_args()
    integration = pathlib.Path(__file__).resolve().parent
    manifest = json.loads((integration / "versions.json").read_text())
    if args.release and (args.publisher_verification or args.kata_deploy or args.external_trustee):
        parser.error("--release uses complete release commits and does not take patch options")
    sources = manifest["release_sources" if args.release else "sources"]
    patches = {}
    if args.publisher_verification:
        profile = manifest["publisher_verification"]
        sources = {**sources, "guest-components": profile["guest-components"]}
        patches = {name: [patch] for name, patch in profile["patches"].items()}
    if args.kata_deploy:
        for name, patch in manifest["kata_deploy"]["patches"].items():
            patches.setdefault(name, []).append(patch)
    if args.external_trustee:
        profile = manifest["external_trustee"]
        sources = {**sources, "trustee": profile["trustee"]}
        patches["trustee"] = [profile["patch"]]
    if not args.release:
        patches.setdefault("kata-containers", []).extend([
            "erofs-verity/kata.patch",
            "workload-initdata/kata.patch",
        ])
    for component in sources.values():
        if not re.fullmatch(r"[0-9a-f]{40}", component["revision"]):
            parser.error("manifest contains an invalid commit ID")
    if args.destination.exists():
        parser.error("destination already exists; choose a new source workspace")
    args.destination.mkdir(parents=True)
    for name, component in sources.items():
        target = args.destination / name
        subprocess.run(["git", "init", "--quiet", str(target)], check=True)
        subprocess.run(["git", "-C", str(target), "remote", "add", "origin", component["repository"]], check=True)
        subprocess.run(["git", "-C", str(target), "fetch", "--depth=1", "origin", component["revision"]], check=True)
        subprocess.run(["git", "-C", str(target), "checkout", "--quiet", "--detach", component["revision"]], check=True)
        actual = subprocess.check_output(["git", "-C", str(target), "rev-parse", "HEAD"], text=True).strip()
        if actual != component["revision"]:
            raise SystemExit(f"{name}: checked-out revision differs from the manifest")
        for filename in patches.get(name, []):
            patch = integration / filename
            subprocess.run(["git", "-C", str(target), "apply", "--check", str(patch)], check=True)
            subprocess.run(["git", "-C", str(target), "apply", str(patch)], check=True)
        print(f"{name}: {actual}", flush=True)


if __name__ == "__main__":
    main()
