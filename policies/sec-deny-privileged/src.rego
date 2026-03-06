package k8sdenyprivileged
import rego.v1

violation contains {"msg": msg} if {
    container := input.review.object.spec.containers[_]
    container.securityContext.privileged == true
    msg := sprintf("Security Violation: Container '%v' is requesting privileged root access. This violates enterprise zero-trust policies.", [container.name])
}