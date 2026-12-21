package k8sdenyprivileged
import rego.v1

test_privileged_init_denied if {
    count(violation) == 1 with input as {"review": {"object": {"spec": {"initContainers": [{"name": "init", "securityContext": {"privileged": true}}]}}}}
}
test_privileged_ephemeral_denied if {
    count(violation) == 1 with input as {"review": {"object": {"spec": {"ephemeralContainers": [{"name": "debug", "securityContext": {"privileged": true}}]}}}}
}
test_unprivileged_container_allowed if {
    count(violation) == 0 with input as {"review": {"object": {"spec": {"containers": [{"name": "api", "securityContext": {"privileged": false}}]}}}}
}
