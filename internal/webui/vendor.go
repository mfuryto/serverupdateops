package webui

import (
	"context"
	"errors"
	"net/http"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

type detectedRelease struct {
	HostID       string `json:"host_id"`
	Destination  string `json:"destination"`
	Bastion      string `json:"bastion,omitempty"`
	Registration string `json:"registration,omitempty"`
	Distribution string `json:"distribution"`
	Version      string `json:"version,omitempty"`
	Codename     string `json:"codename,omitempty"`
	Supported    bool   `json:"supported"`
}

var (
	errUnsupportedVendor    = errors.New("The detected distribution or release has no supported APT vendor feed.")
	errVendorReleaseChanged = errors.New("The server reported a different release during the assessment. Detect its release again.")
)

type vendorRefresh struct {
	Release    detectedRelease               `json:"release"`
	Snapshot   *app.VendorIntelligenceStatus `json:"snapshot,omitempty"`
	Assessment *assessmentReport             `json:"assessment,omitempty"`
}

func (d *dashboard) observeRelease(ctx context.Context, id string) (detectedRelease, app.Host, error) {
	host, err := d.app.Host(id)
	if err != nil {
		return detectedRelease{}, app.Host{}, err
	}
	transport, ok := d.transport.(app.Discoverer)
	if !ok {
		return detectedRelease{}, app.Host{}, errors.New("SSH discovery is unavailable")
	}
	facts, err := transport.Discover(ctx, host.Destination, host.Bastion)
	if err != nil {
		return detectedRelease{}, app.Host{}, err
	}
	_, sourceErr := intelligence.VendorSource(facts.OSID, facts.OSCodename)
	return detectedRelease{
		HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion,
		Registration: host.Registration,
		Distribution: facts.OSID, Version: facts.OSVersion, Codename: facts.OSCodename,
		Supported: sourceErr == nil && facts.APTGetOnPath && facts.DPKGOnPath,
	}, host, nil
}

func (d *dashboard) detectVendor(w http.ResponseWriter, r *http.Request) {
	var input struct {
		operationPasswords
		HostID string `json:"host_id"`
	}
	defer func() { clear(input.Credentials) }()
	if !readOperationJSON(w, r, 1024, &input) {
		return
	}
	select {
	case d.running <- struct{}{}:
		defer func() { <-d.running }()
	default:
		http.Error(w, "An assessment or maintenance operation is active. Try detection again when it finishes.", http.StatusTooManyRequests)
		return
	}
	passwords, ok := d.bindPasswords(r.Context(), w, &input.operationPasswords, true, false)
	if !ok {
		return
	}
	defer clearPasswords(passwords)
	ctx, cancel := context.WithTimeout(r.Context(), assessmentTimeout)
	defer cancel()
	ctx = discovery.WithPasswords(ctx, passwords)
	result, _, err := d.observeRelease(ctx, input.HostID)
	if err != nil {
		http.Error(w, updateError(err), http.StatusBadGateway)
		return
	}
	writeJSON(w, result)
}

func (d *dashboard) refreshVendor(ctx context.Context, id string) (any, error) {
	release, before, err := d.observeRelease(ctx, id)
	if err != nil {
		return nil, err
	}
	report := vendorRefresh{Release: release}
	if !release.Supported {
		return report, errUnsupportedVendor
	}
	snapshot, err := d.vendorFetch(ctx, release.Distribution, release.Codename)
	if err != nil {
		return report, err
	}
	report.Snapshot = &snapshot
	current, err := d.app.Host(id)
	if err != nil {
		return report, err
	}
	if current.PlanTarget() != before.PlanTarget() {
		return report, app.ErrHostEdited
	}
	assessment := d.assessment(ctx, id)
	if packages := assessment.Packages; packages != nil &&
		(packages.Release.Distribution != release.Distribution || packages.Release.Codename != release.Codename) {
		return report, errVendorReleaseChanged
	}
	report.Assessment = &assessment
	return report, nil
}
