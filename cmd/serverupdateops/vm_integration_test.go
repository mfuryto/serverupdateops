package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func TestCloudVMProbe(t *testing.T) {
	config := os.Getenv("SERVERUPDATEOPS_VM_CONFIG")
	if config == "" {
		t.Skip("run tests/probe-vm.sh to provision an isolated cloud image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	a, err := app.FromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddHost(app.Host{ID: "vm", Destination: "fixture-vm"}); err != nil {
		t.Fatal(err)
	}
	ssh := discovery.SSH{ConfigFile: config}
	for {
		result, err := a.DiscoverHost(ctx, "vm", ssh)
		if err == nil {
			facts := result.Facts
			if facts.OSID != os.Getenv("SERVERUPDATEOPS_VM_OS") ||
				facts.OSVersion != os.Getenv("SERVERUPDATEOPS_VM_VERSION") ||
				facts.Architecture != "x86_64" || facts.Kernel == "" || facts.UptimeSeconds <= 0 ||
				!facts.APTGetOnPath || !facts.DPKGOnPath {
				t.Fatalf("unexpected VM facts: %+v", facts)
			}
			t.Logf("verified unprivileged probe in %s %s on %s, kernel %s", facts.OSID, facts.OSVersion, facts.Architecture, facts.Kernel)
			// Cloud-init can still be seeding the local APT lists after SSH
			// is ready. Avoid racing its APT process on a slow emulated guest.
			for {
				attempt, stop := context.WithTimeout(ctx, 10*time.Second)
				err := exec.CommandContext(attempt, "ssh", "-n", "-F", config,
					"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
					"-o", "ConnectTimeout=5", "--", "fixture-vm",
					"test -f /run/serverupdateops-fixture-ready").Run()
				stop()
				if err == nil {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("cloud-init did not finish seeding local signed APT metadata")
				case <-time.After(2 * time.Second):
				}
			}
			assessment, err := a.AssessAPT(ctx, "vm", "dpkg:amd64", ssh)
			if err != nil {
				t.Fatalf("native APT assessment: %v", err)
			}
			pkg := assessment.Assessment
			if pkg.Candidate != "99:1.0+fixture" {
				t.Fatalf("unexpected seeded candidate: %+v", pkg)
			}
			if pkg.DPKG == nil || pkg.DPKG.Architecture != "amd64" || pkg.Installed == "" ||
				pkg.CandidatePriority == nil || pkg.Support.Distribution != os.Getenv("SERVERUPDATEOPS_VM_OS") ||
				pkg.Support.Version != os.Getenv("SERVERUPDATEOPS_VM_VERSION") || pkg.Support.Status == "unknown" ||
				!pkg.SecurityUpdateCandidate || pkg.SecurityScope != "vendor_security" ||
				pkg.Readiness.DPKGAudit != "no_issues_reported" || pkg.Readiness.DPKGAvailableKiB == nil {
				t.Fatalf("incomplete native APT evidence: %+v", pkg)
			}
			if len(pkg.CandidateSources) != 1 || pkg.CandidateSources[0].MetadataStatus != "fresh" ||
				pkg.CandidateSources[0].PublishedAt == nil || pkg.CandidateSources[0].ValidUntil == nil {
				t.Fatalf("unexpected fresh archive evidence: %+v", pkg.CandidateSources)
			}
			stale, err := a.AssessAPT(ctx, "vm", "serverupdateops-stale-fixture", ssh)
			if err != nil || stale.Assessment.SecurityUpdateCandidate || len(stale.Assessment.CandidateSources) != 1 ||
				stale.Assessment.CandidateSources[0].MetadataStatus != "stale" {
				t.Fatalf("unexpected stale archive evidence: %+v (%v)", stale.Assessment, err)
			}
			t.Logf("verified signed fixture metadata, native APT policy and release support for %s %s", pkg.Support.Distribution, pkg.Support.Version)
			all, err := a.AssessAPT(ctx, "vm", "ca-certificates", ssh)
			if err != nil || all.Assessment.DPKG == nil || all.Assessment.DPKG.Architecture != "all" ||
				all.Assessment.Installed == "" {
				t.Fatalf("unexpected architecture-independent package evidence: %+v (%v)", all.Assessment, err)
			}
			missing, err := a.AssessAPT(ctx, "vm", "serverupdateops-nonexistent-fixture", ssh)
			if err != nil || missing.Assessment.DPKG != nil || missing.Assessment.Candidate != "" {
				t.Fatalf("unexpected missing package evidence: %+v (%v)", missing.Assessment, err)
			}

			var output, diagnostics bytes.Buffer
			if code := runPlan(ctx, []string{"create", "--security-only", "vm", "dpkg:amd64"}, &output, &diagnostics, ssh); code != 0 {
				t.Fatalf("native APT plan creation failed: %s", &diagnostics)
			}
			var plan app.PlanRecord
			if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.Approval != nil ||
				plan.Plan.Package.Installed != pkg.Installed || plan.Plan.Package.Candidate != pkg.Candidate {
				t.Fatalf("unexpected native plan: %+v (%v)", plan, err)
			}
			output.Reset()
			if code := runPlan(ctx, []string{"approve", plan.Digest}, &output, &diagnostics, ssh); code != 0 {
				t.Fatalf("native APT plan approval failed: %s", &diagnostics)
			}
			if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.Approval == nil ||
				plan.Approval.PlanDigest != plan.Digest {
				t.Fatalf("unexpected native approval: %+v (%v)", plan, err)
			}
			after, err := a.AssessAPT(ctx, "vm", "dpkg:amd64", ssh)
			if err != nil || after.Assessment.Installed != pkg.Installed {
				t.Fatalf("planning changed the installed package: %+v (%v)", after.Assessment, err)
			}
			t.Logf("verified native plan and approval without installing the candidate")
			return
		}
		if errors.Is(err, discovery.ErrKeyChanged) || errors.Is(err, discovery.ErrFacts) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("VM did not return facts before deadline: %v", err)
		case <-time.After(2 * time.Second):
		}
	}
}
