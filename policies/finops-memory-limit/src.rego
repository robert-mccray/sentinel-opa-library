package k8scontainerlimits
import rego.v1

max_bytes := 4294967296
unit_bytes := {"Ki": 1024, "Mi": 1048576, "Gi": 1073741824, "Ti": 1099511627776}

containers contains container if {
    container := input.review.object.spec.containers[_]
}
containers contains container if {
    container := input.review.object.spec.initContainers[_]
}

# Explicitly support positive whole binary quantities in this reference policy.
# Unsupported Kubernetes quantities are denied, rather than silently passing.
valid_limit(container) if {
    memory := object.get(object.get(object.get(container, "resources", {}), "limits", {}), "memory", "")
    is_string(memory)
    regex.match("^[1-9][0-9]*(Ki|Mi|Gi|Ti)$", memory)
    unit := substring(memory, count(memory) - 2, 2)
    amount := to_number(substring(memory, 0, count(memory) - 2))
    amount * unit_bytes[unit] <= max_bytes
}

violation contains {"msg": msg} if {
    container := containers[_]
    not valid_limit(container)
    msg := sprintf("Container '%v' requires a supported positive memory limit at or below 4Gi.", [container.name])
}
