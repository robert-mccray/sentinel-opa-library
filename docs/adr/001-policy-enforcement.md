# ADR 001: Fail closed on missing or unsupported values

Rules must reject absent required ownership metadata and unsupported memory quantities, rather than treating undefined evaluation as approval. The 4Gi boundary is a demonstration policy, not a universal workload limit. Inspect existing workloads before rollout, choose exception ownership, verify Gatekeeper compatibility, and stage policy changes with audit-only mode before enforcement.
