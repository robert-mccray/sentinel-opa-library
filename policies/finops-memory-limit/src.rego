package k8scontainerlimits

import rego.v1

# Deny if the container has no memory limit specified
violation contains {"msg": msg} if {
    container := input.review.object.spec.containers[_]
    not container.resources.limits.memory
    msg := sprintf("Container '%v' must have a memory limit specified. Cloud waste is not permitted.", [container.name])
}

# Deny if the memory limit exceeds 4Gi
violation contains {"msg": msg} if {
    container := input.review.object.spec.containers[_]
    memory_limit := container.resources.limits.memory
    
    endswith(memory_limit, "Gi")
    to_number(replace(memory_limit, "Gi", "")) > 4
    
    msg := sprintf("Container '%v' requested %v. This exceeds the FinOps maximum limit of 4Gi.", [container.name, memory_limit])
}