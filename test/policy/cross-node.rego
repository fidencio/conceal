# SPDX-License-Identifier: Apache-2.0

# Fixture for the pinned Trustee request/rule contract. The synthetic identities
# below are test inputs, never a substitute for verified guest claims.
package policy

import rego.v1

default allow := false

default allow_concealer_worker := false

repository := "fixture-v1"
layer := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

worker if input.measurement in {"worker-a", "worker-b"}

workload if input.measurement == "approved-workload"

allow_concealer_worker if {
	worker
	data.plugin == "concealer-worker"
	[repo, operation] := data["resource-path"]
	repo == repository
	operation in {"authorize", "sign", "certificate"}
}

allow if {
	worker
	data.plugin == "external"
	[backend, repo, operation] := data["resource-path"]
	backend == "concealer"
	repo == repository
	operation in {"authorize", "sign", "certificate"}
}

allow if {
	worker
	data.plugin == "resource"
	data["resource-path"] == [repository, "worker-identity", "recovery"]
}

# Both roles need the approved layer secret. The worker seals with it and the
# workload opens its authorized backing. Recovery remains worker-only.
allow if {
	worker
	approved_layer_request
}

allow if {
	workload
	approved_layer_request
}

approved_layer_request if {
	data.plugin == "resource"
	data["resource-path"] == [repository, "confidential-layer", layer]
}
