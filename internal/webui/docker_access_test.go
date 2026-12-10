package webui

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

const dockerFixtureHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type dockerAccessFixture struct {
	*fixtureTransport
	grants   int
	knownKey string
}

func (f *dockerAccessFixture) KnownHostKey(_ context.Context, destination, bastion string) (string, error) {
	f.checkRoute(destination, bastion)
	if f.knownKey == "" {
		return "", discovery.ErrKnownHostKey
	}
	return f.knownKey, nil
}

func (f *dockerAccessFixture) InspectDockerAccess(_ context.Context, destination, bastion, _ string) (discovery.DockerAccess, error) {
	f.checkRoute(destination, bastion)
	return discovery.DockerAccess{User: "operator", UID: 1000, GID: 988, State: "eligible"}, nil
}

func (f *dockerAccessFixture) GrantDockerAccess(_ context.Context, destination, bastion, key string, reviewed discovery.DockerAccess) (discovery.DockerAccess, error) {
	f.checkRoute(destination, bastion)
	if key != dockerFixtureHostKey || reviewed.User != "operator" || reviewed.UID != 1000 || reviewed.GID != 988 ||
		reviewed.State != "eligible" {
		return discovery.DockerAccess{}, discovery.ErrDockerAccessDrift
	}
	f.grants++
	reviewed.State = "verified"
	return reviewed, nil
}

func TestDockerAccessGrantRequiresUnexpiredSingleUseReviewAndMaintenanceCode(t *testing.T) {
	d, probe := newFixture(t)
	d.ctx = t.Context()
	d.maintenanceCode = fixtureMaintenanceCode
	fixture := &dockerAccessFixture{fixtureTransport: probe}
	d.transport = fixture
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	target := map[string]any{"target": app.PlanTarget{HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion}}
	report := postUpdate(t, d, "docker-access-review", target, false, http.StatusAccepted)
	if report.Error != discovery.ErrKnownHostKey.Error() {
		t.Fatalf("review without verified host key: %+v", report)
	}
	enrolled := host
	enrolled.HostKey = dockerFixtureHostKey
	if err := d.app.UpdateHost(host, enrolled); err != nil {
		t.Fatal(err)
	}
	review := func() dockerAccessReview {
		t.Helper()
		report := postUpdate(t, d, "docker-access-review", target, false, http.StatusAccepted)
		result, ok := report.Result.(dockerAccessReview)
		if report.Error != "" || !ok || result.User != "operator" || len(result.Reference) != 64 {
			t.Fatalf("invalid review: %+v", report)
		}
		return result
	}
	grant := func(reference, confirm string, maintenance bool, status int) operation {
		t.Helper()
		return postUpdate(t, d, "docker-access-grant", map[string]string{"reference": reference, "confirm": confirm}, maintenance, status)
	}
	unknown := strings.Repeat("a", 64)
	if report := grant(unknown, unknown, true, http.StatusAccepted); report.Error != errDockerAccessReview.Error() {
		t.Fatalf("grant without review: %+v", report)
	}
	expired := review()
	d.operations.mu.Lock()
	d.operations.dockerAccess.Expires = time.Now().Add(-time.Minute)
	d.operations.mu.Unlock()
	if report := grant(expired.Reference, expired.Reference, true, http.StatusAccepted); report.Error != errDockerAccessReview.Error() {
		t.Fatalf("grant with expired review: %+v", report)
	}
	stale := review()
	if err := d.app.UpdateHost(enrolled, host); err != nil {
		t.Fatal(err)
	}
	if report := grant(stale.Reference, stale.Reference, true, http.StatusAccepted); report.Error != discovery.ErrKnownHostKey.Error() {
		t.Fatalf("grant with changed key: %+v", report)
	}
	fixture.knownKey = dockerFixtureHostKey
	replaced := review()
	fixture.knownKey = "a different OpenSSH host key"
	if report := grant(replaced.Reference, replaced.Reference, true, http.StatusAccepted); report.Error != app.ErrHostEdited.Error() {
		t.Fatalf("grant kept using a stale OpenSSH key: %+v", report)
	}
	fixture.knownKey = dockerFixtureHostKey
	ready := review()
	grant(ready.Reference, ready.Reference, false, http.StatusForbidden)
	grant(ready.Reference, unknown, true, http.StatusBadRequest)
	if fixture.grants != 0 {
		t.Fatal("an unconfirmed grant reached the transport")
	}
	report = grant(ready.Reference, ready.Reference, true, http.StatusAccepted)
	if got, ok := report.Result.(dockerAccessReview); report.Error != "" || !ok || got.State != "verified" || fixture.grants != 1 {
		t.Fatalf("approved grant did not complete: %+v", report)
	}
	if report := grant(ready.Reference, ready.Reference, true, http.StatusAccepted); report.Error != errDockerAccessReview.Error() || fixture.grants != 1 {
		t.Fatalf("grant reference was reusable: %+v", report)
	}
}
