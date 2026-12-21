package k8scontainerlimits
import rego.v1

test_valid_memory_limit_passes if {
    count(violation) == 0 with input as {
        "review": {
            "object": {
                "spec": {
                    "containers": [{"name": "sentinel-api", "resources": {"limits": {"memory": "2Gi"}}}]
                }
            }
        }
    }
}

test_missing_memory_limit_fails if {
    count(violation) == 1 with input as {
        "review": {
            "object": {
                "spec": {
                    "containers": [{"name": "rogue-api", "resources": {}}]
                }
            }
        }
    }
}

test_excessive_memory_limit_fails if {
    count(violation) == 1 with input as {
        "review": {
            "object": {
                "spec": {
                    "containers": [{"name": "data-hog", "resources": {"limits": {"memory": "8Gi"}}}]
                }
            }
        }
    }
}
test_excessive_mib_denied if {
    count(violation) == 1 with input as {"review": {"object": {"spec": {"containers": [{"name":"api", "resources":{"limits":{"memory":"4097Mi"}}}]}}}}
}
test_exact_boundary_allowed if {
    count(violation) == 0 with input as {"review": {"object": {"spec": {"containers": [{"name":"api", "resources":{"limits":{"memory":"4096Mi"}}}]}}}}
}
test_unsupported_quantity_denied if {
    count(violation) == 1 with input as {"review": {"object": {"spec": {"containers": [{"name":"api", "resources":{"limits":{"memory":"999G"}}}]}}}}
}
