"""Small read-only OCI registry for the Linux smoke test."""

import base64
import gzip
import hmac
import hashlib
import io
import json
import os
import platform
import ssl
import subprocess
import sys
import tarfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def layer(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            if name == "bin/busybox":
                info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def descriptor(kind, data):
    return {"mediaType": kind, "size": len(data), "digest": digest(data)}


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


base = "/v2/smoke/image/"
base_files = {"base": b"base\n", "removed": b"hidden\n",
              "conceal-visibility": b"conceal-fixture-layer-plaintext-v1\n"}
if os.environ.get("CONFIDENTIAL_LOCAL_BUSYBOX"):
    with open(os.environ["CONFIDENTIAL_LOCAL_BUSYBOX"], "rb") as executable:
        base_files["bin/busybox"] = executable.read()
tars = [layer(base_files),
        layer({"top": b"top\n", ".wh.removed": b""})]
compressed = [gzip.compress(data, mtime=0) for data in tars]
content = {}
layers = []
for data in compressed:
    desc = descriptor("application/vnd.oci.image.layer.v1.tar+gzip", data)
    layers.append(desc)
    content[base + "blobs/" + desc["digest"]] = (desc, data)
arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
def add_manifest(tag, diff_ids, image_layers, image_config=None, docker_schema=False):
    config = encode({"architecture": arch, "os": "linux",
                     "rootfs": {"type": "layers", "diff_ids": diff_ids},
                     "config": {} if image_config is None else image_config})
    config_type = ("application/vnd.docker.container.image.v1+json" if docker_schema
                   else "application/vnd.oci.image.config.v1+json")
    config_desc = descriptor(config_type, config)
    content[base + "blobs/" + config_desc["digest"]] = (config_desc, config)
    manifest_type = ("application/vnd.docker.distribution.manifest.v2+json" if docker_schema
                     else "application/vnd.oci.image.manifest.v1+json")
    manifest = encode({"schemaVersion": 2, "mediaType": manifest_type,
                       "config": config_desc, "layers": image_layers})
    manifest_desc = descriptor(manifest_type, manifest)
    for ref in (tag, manifest_desc["digest"]):
        content[base + "manifests/" + ref] = (manifest_desc, manifest)
    return manifest_desc["digest"]


expected_manifest = add_manifest(
    "latest", [digest(data) for data in tars], layers,
    {"Labels": {"test.visibility": "conceal-fixture-public-config-v1"}},
)
if len(sys.argv) > 2:
    with open(sys.argv[2], "w", encoding="ascii") as file:
        file.write(expected_manifest + "\n")
warm_manifest = add_manifest("warm-alias", [digest(data) for data in tars], layers,
             {"Labels": {"test.manifest": "warm-alias"}})
warm_desc, _ = content[base + "manifests/" + warm_manifest]
index_type = "application/vnd.oci.image.index.v1+json"
index = encode({"schemaVersion": 2, "mediaType": index_type, "manifests": [
    {**warm_desc, "platform": {"os": "linux", "architecture": "s390x"}},
    {**warm_desc, "platform": {"os": "linux", "architecture": arch}},
]})
index_desc = descriptor(index_type, index)
for ref in ("warm-index", index_desc["digest"]):
    content[base + "manifests/" + ref] = (index_desc, index)

repacked = []
for data in tars:
    blob = gzip.compress(data, mtime=123)
    desc = descriptor("application/vnd.docker.image.rootfs.diff.tar.gzip", blob)
    content[base + "blobs/" + desc["digest"]] = (desc, blob)
    repacked.append(desc)
add_manifest("repacked", [digest(data) for data in tars], repacked,
             {"Labels": {"test.manifest": "repacked"}}, docker_schema=True)
add_manifest("bad-warm", [digest(data) for data in tars], layers[::-1],
             {"Labels": {"test.manifest": "bad-warm"}})
add_manifest("bad-diff", ["sha256:" + "0" * 64], layers[:1])
launcher_tar = layer({"launcher": b"native launcher\n"})
launcher_archive = gzip.compress(launcher_tar, mtime=0)
launcher_desc = descriptor("application/vnd.oci.image.layer.v1.tar+gzip", launcher_archive)
content[base + "blobs/" + launcher_desc["digest"]] = (launcher_desc, launcher_archive)
add_manifest("launcher", [digest(launcher_tar)], [launcher_desc])

if publisher_key := os.environ.get("CONFIDENTIAL_LOCAL_COSIGN_KEY"):
    repository = "127.0.0.1:35801/smoke/image"
    subjects = {desc["digest"] for path, (desc, _) in content.items()
                if path.startswith(base + "manifests/sha256:")}
    for subject in sorted(subjects):
        payload = encode({"critical": {
            "identity": {"docker-reference": repository},
            "image": {"docker-manifest-digest": subject},
            "type": "cosign container image signature",
        }})
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", publisher_key],
            input=payload, capture_output=True, check=True,
        ).stdout
        payload_desc = descriptor("application/vnd.dev.cosign.simplesigning.v1+json", payload)
        payload_desc["annotations"] = {
            "dev.cosignproject.cosign/signature": base64.b64encode(signature).decode("ascii"),
        }
        content[base + "blobs/" + payload_desc["digest"]] = (payload_desc, payload)
        empty_config = b"{}"
        config_desc = descriptor("application/vnd.oci.image.config.v1+json", empty_config)
        content[base + "blobs/" + config_desc["digest"]] = (config_desc, empty_config)
        kind = "application/vnd.oci.image.manifest.v1+json"
        manifest = encode({"schemaVersion": 2, "mediaType": kind,
                           "config": config_desc, "layers": [payload_desc]})
        tag = subject.replace(":", "-", 1) + ".sig"
        manifest_entry = (descriptor(kind, manifest), manifest)
        for ref in (tag, manifest_entry[0]["digest"]):
            content[base + "manifests/" + ref] = manifest_entry

with open(sys.argv[1], "w", encoding="ascii") as file:
    for desc in layers:
        file.write(desc["digest"].split(":", 1)[1] + "\n")


auth_path = os.environ.get("CONFIDENTIAL_LOCAL_REGISTRY_BASIC_FILE")
authorization = ""
if auth_path:
    with open(auth_path, encoding="ascii") as file:
        authorization = "Basic " + file.read().strip()


class Registry(BaseHTTPRequestHandler):
    def do_GET(self):
        if authorization and not hmac.compare_digest(self.headers.get("Authorization", ""), authorization):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="fixture"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        path = self.path.partition("?")[0]
        data = b"{}"
        if path == "/v2/":
            desc = descriptor("application/json", data)
        elif path in content:
            desc, data = content[path]
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Docker-Distribution-API-Version", "registry/2.0")
        self.send_header("Content-Type", desc["mediaType"])
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Docker-Content-Digest", desc["digest"])
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_GET


bind = os.environ.get("CONFIDENTIAL_LOCAL_REGISTRY_BIND", "127.0.0.1")
server = ThreadingHTTPServer((bind, 35801), Registry)
if len(sys.argv) > 3:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[3], sys.argv[4])
    server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
