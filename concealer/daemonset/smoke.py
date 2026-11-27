#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile

DIGEST = r"sha256:[0-9a-f]{64}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def connection(settings, timeout, identity=None):
    context = ssl.create_default_context(cadata=settings["tls"]["caPEM"])
    if identity is not None:
        context.load_cert_chain(*identity)
    return http.client.HTTPSConnection("127.0.0.1", settings["vm"]["hostPort"], context=context, timeout=timeout)


def require_live_revocation(conn, request, settings):
    socket = conn.sock
    require(socket is not None, "worker closed the original TLS connection")
    if "trusteeAuthority" in settings:
        action = "Remove this worker's allow_concealer_worker grant from Trustee"
    else:
        action = "Revoke this worker's token at Vault or OpenBao"
    input(f"{action} and revoke any source registry credential, then press Enter: ")
    resolve = {"image": request["image"], "platform": {"os": "linux", "architecture": "amd64"}}
    cached = dict(request, backing="sha256:" + "0" * 64, recovery="dGVzdA==")
    for path, body in (("/resolve", resolve), ("/", request), ("/", cached)):
        conn.request("POST", path, body=json.dumps(body), headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        response.read()
        require(conn.sock is socket, "revocation check lost the original TLS connection")
        require(response.status == 403, f"revoked worker accepted a request to {path}")
    print("CONCEALER_REVOCATION_OK")


def smoke(settings):
    request = json.loads(Path(sys.argv[2]).read_text())
    public_key = Path(sys.argv[3]).read_text()
    require(set(request) == {"image", "manifest", "layer", "chain_id"} and all(
        re.fullmatch(DIGEST, request[key]) for key in ("manifest", "layer", "chain_id")
    ), "provide a pinned layer request without cached backing")
    require(request["image"].endswith("@" + request["manifest"]), "pin the image to the fixture manifest")
    require(public_key.strip().startswith("-----BEGIN PUBLIC KEY-----"),
            "provide the trusted worker signing public key")
    # A no-client request must fail before a real preparation is attempted.
    conn = connection(settings, timeout=10)
    try:
        conn.request("POST", "/", body=json.dumps(request), headers={"Content-Type": "application/json"})
        require(conn.getresponse().status == 403, "worker accepted a request without a client certificate")
    finally:
        conn.close()
    identity = (sys.argv[4], sys.argv[5])
    wrong_digest = "sha256:" + "0" * 64
    wrong_repository = request["image"].split("@", 1)[0]
    wrong_image = f"{wrong_repository}@{wrong_digest}"
    bad_layer = dict(request, image=wrong_image, manifest=wrong_digest)
    for path, body in (
        ("/resolve", {"image": wrong_image, "platform": {"os": "linux", "architecture": "amd64"}}),
        ("/", bad_layer),
        ("/", dict(bad_layer, backing=wrong_digest, recovery="dGVzdA==")),
    ):
        conn = connection(settings, timeout=10, identity=identity)
        try:
            conn.request("POST", path, body=json.dumps(body), headers={"Content-Type": "application/json"})
            require(conn.getresponse().status == 403, f"worker accepted an unauthorized request to {path}")
        finally:
            conn.close()
    conn = connection(settings, timeout=120, identity=identity)
    try:
        conn.request("POST", "/", body=json.dumps(request), headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        require(response.status == 200, f"layer preparation returned HTTP {response.status}")
        envelope = response.getheader("X-Confidential-Layer", "")
        require(envelope and response.getheader("X-Confidential-Recovery"), "missing preparation metadata")
        signed = json.loads(base64.urlsafe_b64decode(envelope + "=" * (-len(envelope) % 4)))
        payload = base64.b64decode(signed["payload"], validate=True)
        signature = base64.b64decode(signed["signature"], validate=True)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "pub.pem").write_text(public_key)
            (work / "payload").write_bytes(b"confidential-snapshotter/layer/v1\0" + payload)
            (work / "signature").write_bytes(signature)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey",
                            str(work / "pub.pem"), "-in", str(work / "payload"),
                            "-sigfile", str(work / "signature")], check=True)
        descriptor = json.loads(payload)
        require(all(descriptor.get(key) == request[key] for key in ("manifest", "layer", "chain_id")),
                "signed descriptor does not match the requested layer")
        diff_id = descriptor["diff_id"]
        require(re.fullmatch(DIGEST, diff_id), "signed descriptor has an invalid DiffID")
        require(descriptor["key_ref"] ==
                f"kbs:///{settings['trustee']['keyRepository']}/confidential-layer/{diff_id.split(':')[1]}",
                "signed descriptor has the wrong Trustee layer key reference")
        digest = hashlib.sha256()
        size = 0
        while block := response.read(1 << 20):
            digest.update(block)
            size += len(block)
        require(size > 0 and size == descriptor["size"] and
                f"sha256:{digest.hexdigest()}" == descriptor["blob"] == response.getheader("Docker-Content-Digest"),
                "prepared blob does not match the signed descriptor")
        if "--revocation-test" in sys.argv[6:]:
            require_live_revocation(conn, request, settings)
    finally:
        conn.close()
    print("CONCEALER_SMOKE_OK")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 6 or sys.argv[6:] == ["--revocation-test"],
                "usage: smoke.sh SETTINGS_JSON REQUEST_JSON SIGNING_PUBLIC_KEY CLIENT_CERT CLIENT_KEY [--revocation-test]")
        smoke(json.loads(Path(sys.argv[1]).read_text()))
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError, http.client.HTTPException) as error:
        sys.exit(f"concealer smoke: {error}")
