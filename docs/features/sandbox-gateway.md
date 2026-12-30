---
type:    feature
status:  in-progress
owner:   armosec/node-agent
scope:   repo
related_code:
  - charts/kubescape-operator/values.yaml
  - charts/rapid7-operator/values.yaml
---

# AI Sandbox L7 gateway in the private charts

Both wrapper charts (from `1.43.0-private.rc1`; `1.44.0-private.rc1` is on upstream 1.44.0) carry
upstream kubescape-operator's sandbox gateway: a host-network DaemonSet (Envoy, node controller, processor) that node-agent redirects
sandboxed pods' egress to. It is **off by default** (`capabilities.sandboxGateway: disable`).

## What the private charts change

Only the processor image. `sandboxGateway.processor.image` is
`quay.io/armosec/sandbox-gateway-processor`, ARMO's build from `armosec/private-node-agent`
(credential masking and upload of captures and verdicts to the events collector). It is released with
the agent and carries the same `v0.0.N` tag as `nodeAgent.image.tag`; bump both together. Envoy, the
node controller and the drain helper stay on the upstream images.

The chart decides some processor flags from the image tag, and it can read only upstream release tags.
So the private charts set `sandboxGateway.processor.knowsListener: true`: the processor from
private-node-agent v0.0.695 and later is built on sandbox-gateway v0.2.0 and takes `--listener-port`.

## Enabling it on a cluster

| Value | Why |
|---|---|
| `kubescape-operator.capabilities.sandboxGateway: enable` | renders the gateway, its RBAC and the operator's issuer and trust webhook |
| `kubescape-operator.sandboxGateway.captureConfig.reportReceiverUrl` | the env's report receiver (`https://...`). Empty: no capture config is downloaded and the processor records nothing |
| `OTEL_EVENTS_EXPORTER_ENDPOINT` (and other `OTEL_EVENTS_*`) in `kubescape-operator.nodeAgent.env` | the chart copies them to the processor; with an endpoint set it also mounts the cloud secret at `/etc/credentials`. Without it, verdicts and captures are not uploaded |

`nodeAgent.env` is a list, so a values file that sets it replaces the chart's own entries: keep
`IGNORERULEBINDINGS` in it. The gateway needs Kubernetes 1.30 or later, `capabilities.operator` and
`capabilities.admissionController` on, and `certificates.strategy: template`; the render fails otherwise.

**Not supported on GKE Autopilot.** The gateway runs on the host network with the BPF capability, and
no Autopilot `WorkloadAllowlist` covers it (the vendored allowlists under `gke-allowlist/` cover
node-agent only), so Autopilot rejects its pods. Leave it off there.

The per-env values for ARMO's own clusters live in `kubernetes-deployment`
(`armo-main/armo-env/infra/values/<env>/kubescape-values.yaml`).

## Private node-agent tags and sandboxPolicy

The upstream chart decides from the node-agent tag whether `nodeAgent.sandboxPolicy.image` and `controlRoot` are required, and whether `startGate.startupTaint` and `sandboxGateway.netnsUpstream` may be on. It reads the private `v0.0.x` tags as a node-agent older than v0.3.389. From `1.44.0-private.rc1`, both charts set `nodeAgent.sandboxPolicy.privateBuild: true` (upstream 1.44.0), so these tag checks are skipped. The placeholders (`image: "unused-by-current-node-agent"`, `controlRoot: /var/run/kubescape-sandbox`) are no longer needed and are kept until SUB-10849 removes them; current node-agents ignore both.
