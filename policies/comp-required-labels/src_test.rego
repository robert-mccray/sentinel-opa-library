package k8srequiredlabels
import rego.v1

test_no_labels_denied if {
    count(violation) == 1 with input as {"review": {"object": {"metadata": {}}}}
}
test_blank_label_denied if {
    count(violation) == 1 with input as {"review": {"object": {"metadata": {"labels": {"owner": "", "cost-center": "team1"}}}}}
}
test_required_labels_accepted if {
    count(violation) == 0 with input as {"review": {"object": {"metadata": {"labels": {"owner": "team1", "cost-center": "platform"}}}}}
}
