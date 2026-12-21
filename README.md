# Sentinel OPA Policy Library

![Policy validation](https://github.com/robert-mccray/sentinel-opa-library/actions/workflows/opa-test.yaml/badge.svg)

**Maturity:** reference policy library with executable Rego tests. No claim of enforcement on a live cluster.

The project demonstrates deterministic Kubernetes admission rules for least privilege, image registry boundaries, ownership labels and memory-budget guardrails.

| Policy | Intent |
|---|---|
| `sec-deny-privileged` | Reject privileged regular, init and ephemeral containers |
| `sec-approved-registry` | Require images under the configured registry prefix |
| `comp-required-labels` | Require non-empty owner and cost-center labels |
| `finops-memory-limit` | Require positive whole binary memory quantities up to 4Gi for regular/init containers |

## Validate locally

Install OPA from its official distribution (not npm), then:

```bash
opa test ./policies -v
opa fmt -d ./policies
```

Each rule consumes a Gatekeeper-style admission review. Example manifests for supported constraints are in the policy directories. Admission constraints and templates must be independently validated and deployed to a disposable cluster before enforcement; the unit tests alone do not prove cluster-wide coverage.

## Design decisions

Default-deny unsupported memory formats in the reference policy rather than interpreting ambiguous units; this deliberately restricts some valid Kubernetes quantities. Registry prefix control is not image signing, and privileged checks are not a complete pod security baseline. Test exceptions and operational impact before applying policies to real workloads.

[Security](SECURITY.md) · [ADR](docs/adr/001-policy-enforcement.md)
