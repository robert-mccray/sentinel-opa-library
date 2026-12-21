package k8sapprovedregistry
import rego.v1

approved_registry := "sentinel.azurecr.io/"
containers contains c if { c := input.review.object.spec.containers[_] }
containers contains c if { c := input.review.object.spec.initContainers[_] }
containers contains c if { c := input.review.object.spec.ephemeralContainers[_] }

valid_image(container) if {
    is_string(container.image)
    startswith(container.image, approved_registry)
}

violation contains {"msg": msg} if {
    container := containers[_]
    not valid_image(container)
    msg := sprintf("Container '%v' must use an image under %v", [container.name, approved_registry])
}
