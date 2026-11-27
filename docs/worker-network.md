# Worker VM deployment and network boundary

Run one preparation VM per selected workload node. The DaemonSet launcher
forwards node-loopback traffic to the guest over TCP. The VM serves
preparation requests during `PullImage`. The guest treats the node and the
network as untrusted. Bind the registry, key broker, and worker authority
endpoints to owner-approved measured configuration. The examples use the
CoCo guest-components and Trustee path. The Trustee-only profile
uses KBS as the worker authority. Other integrations must provide the
same connection guarantees.
See the [threat model](threat-model.md) for asset ownership and the conditions
for a hostile-host claim.

| Connection | Production requirement |
| --- | --- |
| Node proxy to preparation API | Mutual TLS with certificates scoped to node identity and a worker server identity. Terminate TLS inside the worker. A load balancer may forward TCP. Authorize each preparation request independently of TLS, including cache hits. |
| Worker to OCI registry, token service, and blob storage | Use the measured HTTPS destination policy for metadata and blobs. Permit only configured token URLs and approved blob storage origins. Strip credentials on storage redirects. Fetch registry credentials through the worker's attested secret path. |
| Worker and workload guest to the key broker | Verify the broker's TLS identity and bind secret delivery to the attested guest. Separate worker and workload roles. Scope source credentials and worker authority credentials to the worker and layer keys to authorized guests. The reference broker is Trustee. |
| Worker to the worker authority | Verified HTTPS with a dedicated CA. Check current policy before registry access, sign descriptors remotely, and issue short-lived certificates from guest-generated CSRs. The authority can use Trustee, Vault, or OpenBao. |

With the Trustee worker authority, the guest uses the verified KBS endpoint
for both resources and worker operations. Each operation presents an attestation token and receives a
response encrypted to the guest’s attested session key. Vault and OpenBao
use PKI with a credential released to the attested guest. Node client
certificates identify callers.
A compromised node still has its own client credential, so the worker needs
an image authorization policy and should expose no general file, key, or
execution API. Keep attestation and secret-delivery sockets guest-local.
Avoid putting
registry credentials, signing secrets, or workload keys on the host.

A practical deployment is a small systemd worker image with a fixed service
list, one inbound preparation port, and egress allowed only to the approved
registry, key broker, worker authority, and infrastructure such as the resolver.
Use a private encrypted resolver or pinned bootstrap configuration if DNS
query confidentiality matters. No deployment path should fall back to a
plaintext application protocol if an encrypted connection fails.

Transport and storage checks cover different intervals. TLS protects the
request and response in transit. The signed descriptor and dm-verity bind
the image to ciphertext after it reaches the node cache. The guest needs
the expected image digest and verification key through trusted policy, and
it must build the verity mapping inside the guest before opening LUKS.

Local fixtures may use server-only TLS and fixture keys; they do not satisfy
the production transport contract. The
[Concealer DaemonSet](../concealer/daemonset/README.md#worker-authorization)
requires a verified client certificate and measured digest grants for data
requests. Its node-local smoke runner can exercise denied requests and a
fresh authorized layer. An optional cross-node store would receive only ciphertext and signed
descriptors over verified HTTPS, with separate publisher and reader
credentials. Before production, test
that a missing or wrong client certificate, an untrusted worker certificate,
and a plaintext or downgraded registry endpoint all fail closed.
