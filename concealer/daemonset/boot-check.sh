#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run on the rebooted Kubernetes node with the preparation worker held offline.
set -euo pipefail
node=${1:?usage: boot-check.sh NODE PREVIOUS_BOOT_ID NATIVE_IMAGE [WORKER_PORT]}
previous_boot=${2:?provide the node boot ID recorded before reboot}
image=${3:?provide a native probe image that stays running, such as a pause image}
port=${4:-35802}
local_boot=$(cat /proc/sys/kernel/random/boot_id)
[[ "$previous_boot" =~ ^[0-9a-f-]{36}$ && "$local_boot" != "$previous_boot" ]] ||
    { echo "Expected a different Linux boot ID after reboot" >&2; exit 1; }
[[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port > 0 && 10#$port <= 65535 )) ||
    { echo "Expected a valid worker port" >&2; exit 1; }
tcp_tables=(/proc/net/tcp)
if [[ -r /proc/net/tcp6 ]]; then tcp_tables+=(/proc/net/tcp6); fi
[[ -r "${tcp_tables[0]}" ]] || { echo "Cannot inspect the node TCP listeners" >&2; exit 1; }
printf -v port_hex '%04X' "$((10#$port))"
assert_worker_offline() {
    local listening
    listening=$(awk -v target="$port_hex" '
        $4 == "0A" && toupper(substr($2, length($2) - 3)) == target { online = 1 }
        END { print online ? "yes" : "no" }
    ' "${tcp_tables[@]}")
    if [[ "$listening" == yes ]]; then
        echo "Preparation worker port $port is listening. Hold the DaemonSet offline." >&2
        exit 1
    fi
}
kube() { kubectl --request-timeout=10s "$@"; }
assert_worker_offline
fresh=false
for attempt in {1..60}; do
    if status=$(kube get node "$node" -o \
        jsonpath='{.status.nodeInfo.bootID}{" "}{.status.conditions[?(@.type=="Ready")].status}') &&
        [[ "$status" == "$local_boot True" ]]; then
        fresh=true
        break
    fi
    sleep 5
done
"$fresh" || { echo "$node did not report Ready with boot ID $local_boot" >&2; exit 1; }
assert_worker_offline
namespace=$(kube create -f - -o jsonpath='{.metadata.name}' <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  generateName: concealer-boot-check-
YAML
)
cleanup() {
    local status=$?
    if (( status )); then
        kube -n "$namespace" get pods -o wide >&2 || true
        kube -n "$namespace" get events >&2 || true
    fi
    kube delete namespace "$namespace" --wait=false >/dev/null || true
}
trap cleanup EXIT
python3 - "$namespace" "$node" "$image" <<'PY' | kube create -f -
import json
import sys

namespace, node, image = sys.argv[1:]
print(json.dumps({
    "apiVersion": "v1", "kind": "Pod",
    "metadata": {"namespace": namespace, "name": "native"},
    "spec": {
        "nodeName": node,
        "automountServiceAccountToken": False,
        "restartPolicy": "Never",
        "containers": [{"name": "native", "image": image, "imagePullPolicy": "Always"}],
    },
}))
PY
runtime_class=$(kube -n "$namespace" get pod native -o jsonpath='{.spec.runtimeClassName}')
[[ -z "$runtime_class" ]] || { echo "Admission assigned RuntimeClass $runtime_class to the native probe" >&2; exit 1; }
kubectl -n "$namespace" wait --for=condition=Ready pod/native --timeout=180s
assert_worker_offline
echo "CONCEALER_BOOT_INDEPENDENCE_OK node=$node boot_id=$local_boot"
