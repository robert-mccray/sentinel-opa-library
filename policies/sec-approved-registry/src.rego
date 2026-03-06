package k8sapprovedregistry

import rego.v1

approved_registry := "sentinel.azurecr.io/"

violation contains {"msg": msg} if {
    container := input.review.object.spec.containers[_]
    not startswith(container.image, approved_registry)
    
    msg := sprintf("Container '%v' is attempting to pull an unauthorized image: '%v'. All images must come from %v", [container.name, container.image, approved_registry])
}