package app

import (
	"context"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type policyPlannerFixture struct {
	APTPlanner
	policy  rolloutwire.Policy
	archive string
}

func (f policyPlannerFixture) ReadAPTPolicy(context.Context, string, string) (rolloutwire.Policy, error) {
	return f.policy, nil
}

func (f policyPlannerFixture) APTCandidate(context.Context, string, string, string, string, string) (discovery.APTCandidate, error) {
	return discovery.APTCandidate{SHA256: f.archive}, nil
}

func TestPolicyAPTExecutionRequiresExactArchiveAndUnambiguousService(t *testing.T) {
	archive := strings.Repeat("a", 64)
	change := rolloutwire.Change{
		Package: "example", Architecture: "amd64", Installed: "1.0", Candidate: "2.0",
		Artifact: archive, Service: "example.service",
	}
	pkg := PlanPackage{Selector: "example:amd64", Architecture: "amd64", Installed: "1.0", Candidate: "2.0"}
	host := Host{HostKey: "enrolled-key"}
	alternate := change
	alternate.Service = "alternate.service"
	for _, tc := range []struct {
		name    string
		changes []rolloutwire.Change
		digest  string
		ready   bool
	}{
		{"exact", []rolloutwire.Change{change}, archive, true},
		{"checksum-mismatch", []rolloutwire.Change{change}, strings.Repeat("b", 64), false},
		{"conflicting-services", []rolloutwire.Change{change, alternate}, archive, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := policyPlannerFixture{policy: rolloutwire.Policy{Version: 1, Allowed: tc.changes}, archive: tc.digest}
			execution, note, err := policyAPTExecution(t.Context(), host, pkg, nil, transport)
			if err != nil || tc.ready != (execution != nil) || tc.ready == (note != "") {
				t.Fatalf("execution=%+v note=%q error=%v", execution, note, err)
			}
			if tc.ready && (execution.HostKey != host.HostKey || execution.Artifact != archive || execution.Service != change.Service) {
				t.Fatalf("unexpected execution fields: %+v", execution)
			}
		})
	}
}
