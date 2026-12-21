package k8sdenyprivileged
import rego.v1

containers contains c if { c := input.review.object.spec.containers[_] }
containers contains c if { c := input.review.object.spec.initContainers[_] }
containers contains c if { c := input.review.object.spec.ephemeralContainers[_] }

violation contains {"msg": msg} if {
    container := containers[_]
    container.securityContext.privileged == true
    msg := sprintf("Container '%v' requests privileged execution.", [container.name])
}
