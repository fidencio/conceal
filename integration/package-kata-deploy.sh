#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 PATCHED_KATA_SOURCES CHART_VERSION OUTPUT_DIRECTORY" >&2
    exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
kata_chart="$1/tools/packaging/kata-deploy/helm-chart/kata-deploy"
grep -q 'condition: concealer.enabled' "$kata_chart/Chart.yaml"
mkdir -p "$3"
output=$(cd "$3" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Preserve the vendored NFD chart and bundle the matching worker chart.
cp -R "$kata_chart" "$work/kata-deploy"
helm package "$repo/concealer/daemonset/chart" --destination "$output"
cp "$output/concealer-0.1.0.tgz" "$work/kata-deploy/charts/"
helm package "$work/kata-deploy" --version "$2" --destination "$output"
