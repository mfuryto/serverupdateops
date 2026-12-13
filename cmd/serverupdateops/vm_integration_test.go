package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

func TestMain(m *testing.M) {
	if handled, success := discovery.SSHAskpass(os.Args[1:], os.Stdout); handled {
		if success {
			os.Exit(0)
		}
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestCloudVMProbe(t *testing.T) {
	config := os.Getenv("SERVERUPDATEOPS_VM_CONFIG")
	if config == "" {
		t.Skip("run tests/probe-vm.sh to provision an isolated cloud image")
	}
	// Hosted runners may emulate the guest without hardware acceleration.
	ctx, cancel := context.WithTimeout(context.Background(), 32*time.Minute)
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
	ssh := discovery.SSH{ConfigFile: config, ReadTimeout: 60 * time.Second}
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
			if path := os.Getenv("SERVERUPDATEOPS_VM_QUALIFICATION"); path != "" {
				qualifyGuestBinaries(t, ctx, config, path)
			}
			password := []byte(os.Getenv("SERVERUPDATEOPS_VM_PASSWORD"))
			if len(password) == 0 {
				t.Fatal("disposable VM password fixture is missing")
			}
			t.Cleanup(func() { clear(password) })
			passwordContext := discovery.WithPasswords(ctx, []discovery.Password{{
				Destination: "fixture-vm", SSH: password, Sudo: password,
			}})
			if _, err := a.DiscoverHost(passwordContext, "vm", ssh); err != nil {
				t.Fatalf("verified host with OpenSSH password authentication: %v", err)
			}
			wrongPassword := discovery.WithPasswords(ctx, []discovery.Password{{
				Destination: "fixture-vm", SSH: []byte("wrong-synthetic-password"),
			}})
			if _, err := a.DiscoverHost(wrongPassword, "vm", ssh); !errors.Is(err, discovery.ErrAuth) {
				t.Fatalf("wrong SSH password did not fail authentication: %v", err)
			}
			t.Log("verified password login and rejection of an incorrect SSH password")
			verifyVMHelperInstallation(t, passwordContext, a, ssh)
			configuration, err := a.AssessConfiguration(ctx, "vm", app.LinuxBaselineProfile, ssh)
			if err != nil || len(configuration.Checks) != 3 || configuration.Profile != app.LinuxBaselineProfile {
				t.Fatalf("read-only kernel profile: %+v (%v)", configuration, err)
			}
			if _, err := a.CaptureConfigurationBaseline(ctx, "vm-baseline", "vm", app.LinuxBaselineProfile, ssh); err != nil {
				t.Fatalf("capture VM baseline: %v", err)
			}
			recheck, err := a.VerifyConfigurationRemediation(ctx, "vm-baseline", ssh)
			if err != nil || len(recheck.Changes) != 3 {
				t.Fatalf("read-only configuration baseline recheck: %+v (%v)", recheck, err)
			}
			t.Logf("verified read-only kernel baseline and fresh recheck through OpenSSH on %s", facts.OSID)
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

			execution := &app.ExecutionSpec{
				HostKey: os.Getenv("SERVERUPDATEOPS_VM_HOST_KEY"), Artifact: os.Getenv("SERVERUPDATEOPS_VM_ARTIFACT"),
				Service: "serverupdateops-fixture.service",
			}
			host, err := a.Host("vm")
			if err != nil {
				t.Fatal(err)
			}
			target := app.PlanTarget{HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion}
			executable, err := a.CreateAssistedAPTPlan(ctx, target, "serverupdateops-rollout-fixture:amd64", true, ssh)
			if err != nil || executable.Plan.Execution == nil || *executable.Plan.Execution != *execution {
				t.Fatalf("resolve executable plan from known_hosts, protected policy and authenticated APT metadata: %+v (%v)", executable, err)
			}
			updates, err := ssh.ListAPTUpdates(passwordContext, "fixture-vm", "")
			if err != nil {
				t.Fatalf("read cached APT update list: %v", err)
			}
			if updates.RemoteHostname == "" || updates.IndexCount == nil || *updates.IndexCount == 0 || updates.NewestIndex == nil {
				t.Fatalf("missing cached APT index evidence: %+v", updates)
			}
			var found bool
			for _, update := range updates.Updates {
				if update.Package == "serverupdateops-rollout-fixture" && update.Installed == "1.0" && update.Candidate == "2.0" {
					found = true
				}
			}
			if !found {
				t.Fatal("available APT updates omitted the synthetic package")
			}
			archive, err := ssh.APTCandidate(passwordContext, "fixture-vm", "", "serverupdateops-rollout-fixture:amd64", "2.0", "amd64")
			if err != nil || archive.SHA256 != execution.Artifact || archive.SourceVersion != "2.0" {
				t.Fatalf("verify cached candidate source and archive: %+v (%v)", archive, err)
			}
			t.Log("verified cached APT updates and candidate archive metadata")
			t.Log("created pinned canary execution plan")
			if _, err := a.ApprovePlan(ctx, executable.Digest, ssh); err != nil {
				t.Fatalf("approve executable plan: %v", err)
			}
			t.Log("approved pinned canary execution plan")
			before, err := a.AssessAPT(ctx, "vm", "serverupdateops-rollout-fixture:amd64", ssh)
			if err != nil || before.Assessment.Installed != "1.0" || executable.Plan.Package.Candidate != "2.0" {
				t.Fatalf("planning or approval changed the fixture baseline: %+v (%v)", before.Assessment, err)
			}
			installVMIntelligenceFixture(t, a, pkg.Support.Distribution, pkg.Support.Codename)
			assertVMIntelligence(t, ctx, a, ssh, "affected")
			job, err := a.StartRollout(passwordContext, []string{executable.Digest}, lostVMReply{ssh})
			if !errors.Is(err, app.ErrRolloutPaused) || len(job.Hosts) != 1 || job.Hosts[0].State != "unknown" {
				if len(job.Hosts) == 1 && job.Hosts[0].Result != nil {
					t.Logf("canary result: %+v", *job.Hosts[0].Result)
				}
				t.Fatalf("simulated lost canary reply: %+v (%v)", job, err)
			}
			job, err = a.ReconcileRollout(passwordContext, job.ID, ssh)
			if err != nil || job.Hosts[0].State != "verified" ||
				job.Hosts[0].Result == nil || !job.Hosts[0].Result.NewInvocation {
				t.Fatalf("isolated canary upgrade reconciliation: %+v (%v)", job, err)
			}
			upgraded, err := a.AssessAPT(ctx, "vm", "serverupdateops-rollout-fixture:amd64", ssh)
			if err != nil || upgraded.Assessment.Installed != "2.0" {
				t.Fatalf("canary package did not reach expected version: %+v (%v)", upgraded.Assessment, err)
			}
			assertVMIntelligence(t, ctx, a, ssh, "installed_version_at_or_above_fix")
			t.Log("verified password-authenticated sudo canary, new active service invocation and installed source version reassessment")
			verifyVMDockerAccess(t, ctx, passwordContext, ssh)
			verifyVMHostAgent(t, ctx, passwordContext, ssh)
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

func verifyVMHostAgent(t *testing.T, ctx, passwordContext context.Context, ssh discovery.SSH) {
	t.Helper()
	file, err := os.Open(os.Getenv("SERVERUPDATEOPS_VM_AGENT"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	const destination = "fixture-vm"
	secret := strings.Repeat("e", 64)
	key := os.Getenv("SERVERUPDATEOPS_VM_HOST_KEY")
	previous, err := os.Open(os.Getenv("SERVERUPDATEOPS_VM_AGENT_PREVIOUS"))
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	jqVersion := func() (string, error) {
		out, err := exec.CommandContext(ctx, "ssh", "-n", "-F", ssh.ConfigFile, "-o", "StrictHostKeyChecking=yes",
			"-o", "BatchMode=yes", "--", destination, "if command -v jq >/dev/null; then jq --version; fi").Output()
		return strings.TrimSpace(string(out)), err
	}
	beforeJQ, err := jqVersion()
	if err != nil {
		t.Fatalf("check jq before installing the agent: %v", err)
	}
	if err := ssh.InstallHostAgentBinary(passwordContext, destination, "", key, secret, previous); err != nil {
		t.Fatalf("install host agent over pinned SSH and sudo: %v", err)
	}
	wantJQ := beforeJQ
	if wantJQ == "" {
		wantJQ = "jq-fixture"
	}
	if got, err := jqVersion(); err != nil || got != wantJQ {
		t.Fatalf("jq after agent installation = %q, want %q (%v)", got, wantJQ, err)
	}
	client := discovery.AgentClient{SSH: ssh, Destination: destination, HostKey: key, Key: secret}
	var protocol string
	if err := client.Call(ctx, "ping", nil, &protocol); err != nil || protocol != agentwire.ProtocolV1 {
		t.Fatalf("host agent did not authenticate without the sudo password: %q (%v)", protocol, err)
	}
	if err := ssh.InstallHostAgentBinary(passwordContext, destination, "", key, secret, file); err != nil {
		t.Fatalf("update host agent using existing enrollment: %v", err)
	}
	if got, err := jqVersion(); err != nil || got != wantJQ {
		t.Fatalf("jq after agent update = %q, want %q (%v)", got, wantJQ, err)
	}
	if err := client.Call(ctx, "ping", nil, &protocol); err != nil || protocol != agentwire.ProtocolV13 {
		t.Fatalf("updated host agent protocol: %q (%v)", protocol, err)
	}
	wrong := client
	wrong.Key = strings.Repeat("0", 64)
	if err := wrong.Call(ctx, "ping", nil, &protocol); err == nil {
		t.Fatal("host agent accepted a different enrollment key")
	}
	fixture := func(argument string) {
		t.Helper()
		command := exec.CommandContext(ctx, "ssh", "-n", "-F", ssh.ConfigFile, "-o", "StrictHostKeyChecking=yes",
			"-o", "BatchMode=yes", "--", destination, "sudo -n -- /usr/libexec/serverupdateops-agent-test-fixture"+argument)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("prepare isolated agent fixture: %v (%s)", err, output)
		}
	}
	next := client
	next.Key = strings.Repeat("d", 64)
	reopen := func() io.Reader {
		t.Helper()
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		return file
	}
	if err := ssh.InstallHostAgentBinary(passwordContext, destination, "", key, next.Key, reopen()); err == nil {
		t.Fatal("ordinary agent installation replaced the old controller key")
	}
	if err := ssh.ReenrollHostAgentBinary(ctx, destination, "", key, next.Key, reopen()); err == nil {
		t.Fatal("re-enrolled without target sudo")
	}
	fixture(" busy")
	if err := ssh.ReenrollHostAgentBinary(passwordContext, destination, "", key, next.Key, reopen()); !errors.Is(err, discovery.ErrAgentBusy) {
		t.Fatalf("re-enrolled with an active or unresolved agent job: %v", err)
	}
	fixture(" idle")
	if err := ssh.ReenrollHostAgentBinary(passwordContext, destination, "", key, next.Key, reopen()); err != nil {
		t.Fatalf("re-enroll over pinned SSH and sudo: %v", err)
	}
	if err := client.Call(ctx, "ping", nil, &protocol); err == nil {
		t.Fatal("old enrollment key still works after re-enrollment")
	}
	client = next
	if err := client.Call(ctx, "ping", nil, &protocol); err != nil || protocol != agentwire.ProtocolV13 {
		t.Fatalf("new enrollment did not authenticate: %q (%v)", protocol, err)
	}
	t.Log("verified re-enrollment requires sudo and idle agent state, and rotates the controller key")
	const project = "/opt/serverupdateops-fixture"
	if files, err := client.InspectComposeFiles(ctx, destination, "", project, []string{project + "/compose.yaml"}); err != nil || len(files.Files) != 1 {
		t.Fatalf("read protected Compose project files: %+v (%v)", files, err)
	}
	writable := project + "/compose-writable.yaml"
	if _, err := client.InspectComposeFiles(ctx, destination, "", project, []string{writable}); err == nil ||
		!strings.Contains(err.Error(), writable+" must be owned by root and writable only by root") {
		t.Fatalf("group-writable Compose file was not identified and blocked: %v", err)
	}
	t.Log("verified protected Compose project files and rejection of a group-writable file")
	fixture("")
	type aptReceipt struct {
		State    string `json:"state"`
		Packages []struct {
			Package      string `json:"package"`
			Before       string `json:"before"`
			After        string `json:"after"`
			Architecture string `json:"architecture"`
		} `json:"packages"`
		ServiceCheck string `json:"service_check"`
		Skipped      []struct {
			agentwire.APTSelection
			Reason string `json:"reason"`
		} `json:"skipped"`
		OverridePhasing bool `json:"override_phasing"`
		Scope           *struct {
			Additional      []agentwire.APTSelection `json:"additional"`
			NewDependencies []agentwire.APTSelection `json:"new_dependencies"`
			PlanChanged     bool                     `json:"plan_changed"`
		} `json:"scope"`
	}
	var result aptReceipt
	selection := []agentwire.APTSelection{{Package: "serverupdateops-rollout-fixture", Architecture: "amd64", Candidate: "2.0"}}
	if err := client.Call(ctx, agentwire.APTUpgradeSelected, selection, &result); err != nil || result.State != "current" ||
		len(result.Packages) != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != "phased" || result.OverridePhasing {
		t.Fatalf("agent did not defer the phased package by default: %+v (%v)", result, err)
	}
	result = aptReceipt{}
	selection[0].ArchiveSHA256 = strings.Repeat("0", 64)
	if err := client.Call(ctx, agentwire.APTUpgradeOverridePhasing, selection, &result); err == nil ||
		!strings.Contains(err.Error(), "reviewed APT archive could not be verified") {
		t.Fatalf("agent accepted a different package archive: %+v (%v)", result, err)
	}
	selection[0].ArchiveSHA256 = os.Getenv("SERVERUPDATEOPS_VM_SELECTED_SHA256")
	if selection[0].ArchiveSHA256 == "" {
		t.Fatal("disposable VM archive digest fixture is missing")
	}
	result = aptReceipt{}
	group := agentwire.APTGroup{Selected: selection, OverridePhasing: true}
	dependency := agentwire.APTSelection{Package: "serverupdateops-agent-dependency", Architecture: "amd64", Candidate: "1.0"}
	if err := client.Call(ctx, agentwire.APTUpgradeGroup, group, &result); err == nil || result.State != "blocked_scope" ||
		result.Scope == nil || result.Scope.PlanChanged || !slices.Equal(result.Scope.NewDependencies, []agentwire.APTSelection{dependency}) ||
		len(result.Packages) != 0 {
		t.Fatalf("agent did not preview the new dependency before installing: %+v (%v)", result, err)
	}
	group.Reviewed, group.NewDependencies = true, result.Scope.NewDependencies
	result = aptReceipt{}
	var stages []agentwire.APTStage
	client.APTProgress = func(stage agentwire.APTStage) { stages = append(stages, stage) }
	if err := client.Call(ctx, agentwire.APTUpgradeGroup, group, &result); err != nil || result.State != "verified" || !result.OverridePhasing ||
		len(result.Packages) != 2 ||
		result.Packages[0].Package != "serverupdateops-agent-dependency" || result.Packages[0].Before != "" || result.Packages[0].After != "1.0" ||
		result.Packages[1].Package != "serverupdateops-rollout-fixture" || result.Packages[1].Before != "1.0" || result.Packages[1].After != "2.0" {
		t.Fatalf("agent did not refresh, apply and verify the signed APT fixture: %+v (%v)", result, err)
	}
	if !slices.ContainsFunc(stages, agentwire.APTStage.Valid) {
		t.Fatalf("agent did not report a live APT stage while applying the fixture: %v", stages)
	}
	t.Logf("observed live APT stages: %v", stages)
	result = aptReceipt{}
	followup := []agentwire.APTSelection{{Package: "serverupdateops-agent-followup", Architecture: "amd64", Candidate: "2.0"}}
	required := agentwire.APTSelection{Package: "serverupdateops-agent-followup-lib", Architecture: "amd64", Candidate: "2.0"}
	group = agentwire.APTGroup{Selected: followup}
	if err := client.Call(ctx, agentwire.APTUpgradeGroup, group, &result); err == nil || result.State != "blocked_scope" ||
		result.Scope == nil || result.Scope.PlanChanged || !slices.Equal(result.Scope.Additional, []agentwire.APTSelection{required}) {
		t.Fatalf("the unselected installed dependency was not identified before installation: %+v (%v)", result, err)
	}
	t.Log("verified APT blocks an unselected installed dependency and reports its exact required version")
	result = aptReceipt{}
	group.Reviewed, group.Additional = true, []agentwire.APTSelection{required}
	if err := client.Call(ctx, agentwire.APTUpgradeGroup, group, &result); err != nil || result.State != "verified" ||
		len(result.Packages) != 2 || result.Packages[0].Package != followup[0].Package || result.Packages[1].Package != required.Package ||
		result.Packages[0].Before != "1.0" || result.Packages[0].After != "2.0" || result.Packages[1].Before != "1.0" || result.Packages[1].After != "2.0" {
		t.Fatalf("the next APT selection did not produce its own verified receipt: %+v (%v)", result, err)
	}
	after, err := client.ListAPTUpdates(ctx, destination, "")
	if err != nil {
		t.Fatalf("reread the package list after agent upgrade: %v", err)
	}
	for _, candidate := range after.Updates {
		if candidate.Package == "serverupdateops-rollout-fixture" || candidate.Package == followup[0].Package || candidate.Package == required.Package {
			t.Fatalf("verified upgrade is still listed as available: %+v", candidate)
		}
	}
	t.Log("verified two consecutive signed APT updates with separate durable receipts")
	verifyVMRootAgent(t, ctx, ssh)
}

func verifyVMRootAgent(t *testing.T, ctx context.Context, ssh discovery.SSH) {
	t.Helper()
	const destination = "root@fixture-vm"
	key := os.Getenv("SERVERUPDATEOPS_VM_HOST_KEY")
	if facts, err := ssh.Discover(ctx, destination, ""); err != nil || facts.OSID == "" {
		t.Fatalf("discover over explicit root SSH: %+v (%v)", facts, err)
	}
	// This is the disposable test guest. Move the earlier sudo-agent
	// enrollment out of the way before testing a fresh root enrollment.
	command := exec.CommandContext(ctx, "ssh", "-n", "-F", ssh.ConfigFile, "-o", "StrictHostKeyChecking=yes", "--", destination,
		"set -e; mv /etc/sudoers.d/serverupdateops-agent /var/lib/serverupdateops-fixture-sudo-rule; "+
			"mv /var/lib/serverupdateops-agent /var/lib/serverupdateops-fixture-agent-state; "+
			"mv /usr/libexec/serverupdateops-agent /usr/libexec/serverupdateops-fixture-old-agent")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("prepare isolated root enrollment: %v (%s)", err, output)
	}
	file, err := os.Open(os.Getenv("SERVERUPDATEOPS_VM_AGENT"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	secret := strings.Repeat("d", 64)
	if err := ssh.InstallHostAgentBinary(ctx, destination, "", key, secret, file); err != nil {
		t.Fatalf("install host agent over pinned root SSH: %v", err)
	}
	client := discovery.AgentClient{SSH: ssh, Destination: destination, HostKey: key, Key: secret}
	var protocol string
	if err := client.Call(ctx, "ping", nil, &protocol); err != nil || protocol != agentwire.ProtocolV13 {
		t.Fatalf("authenticate the direct-root agent RPC: %q (%v)", protocol, err)
	}
	if _, err := client.ListAPTUpdates(ctx, destination, ""); err != nil {
		t.Fatalf("read APT updates over the direct-root route: %v", err)
	}
	var aptResult struct {
		State string `json:"state"`
	}
	if err := client.Call(ctx, "apt-refresh", nil, &aptResult); err != nil || aptResult.State != "refreshed" {
		t.Fatalf("refresh the isolated APT source over the direct-root agent: %+v (%v)", aptResult, err)
	}
	command = exec.CommandContext(ctx, "ssh", "-n", "-F", ssh.ConfigFile, "-o", "StrictHostKeyChecking=yes", "--", destination,
		`test ! -e /etc/sudoers.d/serverupdateops-agent && test "$(cat /var/lib/serverupdateops-agent/operator)" = root`)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("root enrollment wrote a sudo rule or recorded the wrong operator: %v (%s)", err, output)
	}
	t.Log("verified read-only probes, pinned agent installation and authenticated RPC over an existing root SSH route without a sudo rule")
}

func verifyVMDockerAccess(t *testing.T, ctx, passwordContext context.Context, ssh discovery.SSH) {
	t.Helper()
	const destination = "fixture-vm"
	key := os.Getenv("SERVERUPDATEOPS_VM_HOST_KEY")
	reviewed, err := ssh.InspectDockerAccess(passwordContext, destination, "", key)
	if err != nil || reviewed.User != "probe" || reviewed.State != "eligible" {
		t.Fatalf("review Docker access for the unprivileged fixture: %+v (%v)", reviewed, err)
	}
	changed := reviewed
	changed.UID++
	if _, err := ssh.GrantDockerAccess(passwordContext, destination, "", key, changed); !errors.Is(err, discovery.ErrDockerAccessDrift) {
		t.Fatalf("grant with changed fixture UID: %v", err)
	}
	if _, err := ssh.GrantDockerAccess(ctx, destination, "", key, reviewed); !errors.Is(err, discovery.ErrDockerAccessSudo) {
		t.Fatalf("grant without the required sudo password: %v", err)
	}
	got, err := ssh.GrantDockerAccess(passwordContext, destination, "", key, reviewed)
	if err != nil || got.User != reviewed.User || got.State != "verified" {
		t.Fatalf("grant Docker access and verify in fresh session: %+v (%v)", got, err)
	}
	if _, err := ssh.GrantDockerAccess(passwordContext, destination, "", key, reviewed); !errors.Is(err, discovery.ErrDockerAccessDrift) {
		t.Fatalf("grant was eligible a second time: %v", err)
	}
	t.Log("verified sudo-gated group change and unprivileged Docker socket access over fresh SSH")
}

func verifyVMHelperInstallation(t *testing.T, ctx context.Context, a app.App, transport discovery.SSH) {
	t.Helper()
	host, err := a.Host("vm")
	if err != nil {
		t.Fatal(err)
	}
	key := os.Getenv("SERVERUPDATEOPS_VM_HOST_KEY")
	loadBundle := func(name string) helperbundle.Bundle {
		t.Helper()
		file, err := os.Open(os.Getenv(name))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		b, err := helperbundle.Decode(file)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	first := loadBundle("SERVERUPDATEOPS_VM_HELPER_FIRST")
	update := loadBundle("SERVERUPDATEOPS_VM_HELPER_UPDATE")
	wantSetup := discovery.APTHelperSetup{Installer: true, TrustKey: true, Policy: true}
	if setup, err := transport.InspectAPTHelperSetup(ctx, host.Destination, host.Bastion); err != nil || setup != wantSetup {
		t.Fatalf("enrolled guest before helper installation: %+v (%v)", setup, err)
	}
	for _, bundle := range []helperbundle.Bundle{first, update} {
		if result, err := a.InstallAPTHelper(ctx, host, key, bundle, transport); err != nil || result.Digest != bundle.Digest {
			t.Fatalf("signed helper installation at sequence %d: %+v (%v)", bundle.Sequence, result, err)
		}
	}
	wantSetup.Helper = true
	if setup, err := transport.InspectAPTHelperSetup(ctx, host.Destination, host.Bastion); err != nil || setup != wantSetup {
		t.Fatalf("enrolled guest after helper installation: %+v (%v)", setup, err)
	}
	if _, err := a.InstallAPTHelper(ctx, host, key, first, transport); !errors.Is(err, discovery.ErrHelperInstall) {
		t.Fatalf("expected a rejected helper downgrade: %v", err)
	}
	t.Log("verified read-only helper setup, signed installation, update, readback and downgrade rejection")
}

type lostVMReply struct{ discovery.SSH }

func (l lostVMReply) PinHostKey(key string) (discovery.PinnedAPT, error) {
	pinned, err := l.SSH.PinHostKey(key)
	if err != nil {
		return nil, err
	}
	return lostVMTransaction{pinned}, nil
}

type lostVMTransaction struct{ discovery.PinnedAPT }

func (l lostVMTransaction) RunAPTTransaction(ctx context.Context, destination, bastion string, req rolloutwire.Request) (rolloutwire.Result, error) {
	result, err := l.PinnedAPT.RunAPTTransaction(ctx, destination, bastion, req)
	if err == nil && req.Operation == "apply" && result.Status == "verified" {
		return rolloutwire.Result{}, context.DeadlineExceeded
	}
	return result, err
}

func installVMIntelligenceFixture(t *testing.T, a app.App, distribution, codename string) {
	t.Helper()
	const feed = "vm-fixture"
	const payload = `{"schema_version":1,"advisories":[{"id":"FIXTURE-001","source_package":"serverupdateops-rollout-fixture","status":"fixed","fixed_version":"2.0","severity":"high"}]}`
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	encode := base64.StdEncoding.EncodeToString
	if err := a.TrustIntelligence(feed, encode(public)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	manifest, err := json.Marshal(intelligence.Manifest{
		SchemaVersion: 1, Feed: feed, Sequence: 1, Distribution: distribution, Release: codename,
		Signer: intelligence.Fingerprint(public), PayloadSHA256: intelligence.Fingerprint([]byte(payload)),
		GeneratedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := json.Marshal(intelligence.Envelope{Manifest: encode(manifest), Payload: encode([]byte(payload)), Signature: encode(ed25519.Sign(key, manifest))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ImportIntelligence(bytes.NewReader(bundle)); err != nil {
		t.Fatal(err)
	}
}

func assertVMIntelligence(t *testing.T, ctx context.Context, a app.App, ssh discovery.SSH, want string) {
	t.Helper()
	result, err := a.AssessIntelligence(ctx, "vm", "vm-fixture", ssh)
	if err != nil || result.InstalledPackages < 1 || len(result.Findings) != 1 || result.Findings[0].Result != want {
		t.Fatalf("unexpected VM intelligence assessment: %+v (%v), want %s", result, err, want)
	}
}

func qualifyGuestBinaries(t *testing.T, ctx context.Context, config, path string) {
	t.Helper()
	archive, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	const receiver = `set -eu
umask 077
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
tar -xzf - -C "$fixture"
/bin/sh "$fixture/qualify-guest.sh" "$fixture"`
	command := exec.CommandContext(ctx, "ssh", "-F", config, "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "--", "fixture-vm", receiver)
	command.Stdin = archive
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("offline binary lifecycle fixture: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}
