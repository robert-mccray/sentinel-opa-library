package k8srequiredlabels

import rego.v1

required_labels := {"cost-center", "owner"}

violation contains {"msg": msg} if {
    provided_labels := input.review.object.metadata.labels
    missing := {label | some label in required_labels; not provided_labels[label]}
    count(missing) > 0
    
    msg := sprintf("Compliance Violation: You must provide the following labels to deploy: %v", [missing])
}