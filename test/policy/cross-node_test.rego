# SPDX-License-Identifier: Apache-2.0

package policy

import rego.v1

test_both_workers_can_use_same_authority if {
	every identity in ["worker-a", "worker-b"] {
		every op in ["authorize", "sign", "certificate"] {
			allow_concealer_worker with input as {"measurement": identity}
				with data.plugin as "concealer-worker"
				with data["resource-path"] as [repository, op]
		}
	}
}

test_both_workers_can_use_the_external_authority if {
	every identity in ["worker-a", "worker-b"] {
		every op in ["authorize", "sign", "certificate"] {
			allow with input as {"measurement": identity}
				with data.plugin as "external"
				with data["resource-path"] as ["concealer", repository, op]
		}
	}
	not allow with input as {"measurement": "approved-workload"}
		with data.plugin as "external" with data["resource-path"] as ["concealer", repository, "sign"]
	not allow with input as {"measurement": "worker-a"}
		with data.plugin as "external"
		with data["resource-path"] as ["concealer", "_resource", repository, "confidential-layer", layer]
}

test_layer_key_is_shared_by_the_approved_roles if {
	every identity in ["worker-a", "worker-b", "approved-workload"] {
		allow with input as {"measurement": identity}
			with data.plugin as "resource"
			with data["resource-path"] as [repository, "confidential-layer", layer]
	}
}

test_authority_denies_workload_unknown_worker_and_wrong_scope if {
	not allow_concealer_worker with input as {"measurement": "approved-workload"} with data.plugin as "concealer-worker" with data["resource-path"] as [repository, "sign"]
	not allow_concealer_worker with input as {"measurement": "other"} with data.plugin as "concealer-worker" with data["resource-path"] as [repository, "sign"]
	not allow_concealer_worker with input as {"measurement": "worker-b"} with data.plugin as "concealer-worker" with data["resource-path"] as ["other-v1", "sign"]
	not allow_concealer_worker with input as {"measurement": "worker-b"} with data.plugin as "concealer-worker" with data["resource-path"] as [repository, "delete"]
}

test_recovery_is_worker_only if {
	every identity in ["worker-a", "worker-b"] {
		allow with input as {"measurement": identity}
			with data.plugin as "resource"
			with data["resource-path"] as [repository, "worker-identity", "recovery"]
	}
	not allow with input as {"measurement": "approved-workload"} with data.plugin as "resource" with data["resource-path"] as [repository, "worker-identity", "recovery"]
}

test_layer_denies_unapproved_identity_layer_and_repository if {
	not allow with input as {"measurement": "other"} with data.plugin as "resource" with data["resource-path"] as [repository, "confidential-layer", layer]
	not allow with input as {"measurement": "approved-workload"} with data.plugin as "resource" with data["resource-path"] as [repository, "confidential-layer", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
	not allow with input as {"measurement": "worker-b"} with data.plugin as "resource" with data["resource-path"] as ["other-v1", "confidential-layer", layer]
}
