package k8srequiredlabels
import rego.v1

required_labels := {"cost-center", "owner"}

violation contains {"msg": msg} if {
    resource := object.get(input.review, "object", {})
    metadata := object.get(resource, "metadata", {})
    provided := object.get(metadata, "labels", {})
    missing := {label | some label in required_labels; not valid_label(provided, label)}
    count(missing) > 0
    msg := sprintf("Required non-empty labels are missing: %v", [missing])
}

valid_label(labels, key) if {
    value := object.get(labels, key, "")
    is_string(value)
    trim_space(value) != ""
}
