package webui

import (
	"context"
	"net/http"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

func (d *dashboard) prepareHelperSetup(w http.ResponseWriter, r *http.Request, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target app.PlanTarget `json:"target"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 2048, &input) {
		return nil, false
	}
	transport, ok := d.transport.(interface {
		InspectAPTHelperSetup(context.Context, string, string) (discovery.APTHelperSetup, error)
	})
	if !ok {
		http.Error(w, "APT helper status is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		host, err := d.app.Host(input.Target.HostID)
		if err != nil {
			return nil, err
		}
		if host.Destination != input.Target.Destination || host.Bastion != input.Target.Bastion {
			return nil, app.ErrHostEdited
		}
		setup, err := transport.InspectAPTHelperSetup(ctx, host.Destination, host.Bastion)
		if err != nil {
			return nil, err
		}
		return struct {
			Target     app.PlanTarget `json:"target"`
			ObservedAt time.Time      `json:"observed_at"`
			discovery.APTHelperSetup
		}{input.Target, time.Now().UTC(), setup}, nil
	}, true
}

func (d *dashboard) prepareHelperInstall(w http.ResponseWriter, r *http.Request, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		HostID      string              `json:"host_id"`
		Destination string              `json:"destination"`
		Bastion     string              `json:"bastion,omitempty"`
		Key         string              `json:"host_key"`
		Confirm     string              `json:"confirm"`
		Bundle      helperbundle.Bundle `json:"bundle"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, helperbundle.MaxJSON+2048, &input) {
		return nil, false
	}
	if !input.Bundle.Valid() || input.Confirm != input.Bundle.Digest || (input.Key != "" && rolloutwire.ValidateHostKey(input.Key) != nil) {
		http.Error(w, "Confirm the signed bundle digest and use a verified Ed25519 SSH host key.", http.StatusBadRequest)
		return nil, false
	}
	transport, ok := d.transport.(app.APTHelperInstaller)
	if !ok {
		http.Error(w, "APT helper installation transport is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	reviewed := app.Host{ID: input.HostID, Destination: input.Destination, Bastion: input.Bastion}
	return func(ctx context.Context) (any, error) {
		target := app.PlanTarget{HostID: reviewed.ID, Destination: reviewed.Destination, Bastion: reviewed.Bastion}
		key := input.Key
		if key == "" {
			host, err := d.reviewedMaintenanceHost(target)
			if err != nil {
				return nil, err
			}
			key, err = app.EffectiveHostKey(ctx, host, transport)
			if err != nil {
				return nil, err
			}
		}
		result, err := d.app.InstallAPTHelper(ctx, reviewed, key, input.Bundle, transport)
		if err != nil {
			return nil, err
		}
		return struct {
			Target app.PlanTarget `json:"target"`
			helperbundle.Result
		}{target, result}, nil
	}, true
}
