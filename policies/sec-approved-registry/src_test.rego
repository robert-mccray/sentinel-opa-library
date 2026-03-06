package k8sapprovedregistry
import rego.v1

test_approved_registry_passes if {
    count(violation) == 0 with input as {
        "review": {
            "object": {
                "spec": {
                    "containers": [{"name": "good-container", "image": "sentinel.azurecr.io/app:v1"}]
                }
            }
        }
    }
}

test_unauthorized_registry_fails if {
    count(violation) == 1 with input as {
        "review": {
            "object": {
                "spec": {
                    "containers": [{"name": "bad-container", "image": "docker.io/nginx:latest"}]
                }
            }
        }
    }
}