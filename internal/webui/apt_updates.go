package webui

import (
	"context"
	"net/http"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func (d *dashboard) prepareAPTUpdates(w http.ResponseWriter, r *http.Request, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target app.PlanTarget `json:"target"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 2048, &input) {
		return nil, false
	}
	transport, ok := d.transport.(interface {
		ListAPTUpdates(context.Context, string, string) (discovery.APTUpdatesSnapshot, error)
	})
	if !ok {
		http.Error(w, "APT update listing is unavailable.", http.StatusServiceUnavailable)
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
		updates, err := transport.ListAPTUpdates(ctx, host.Destination, host.Bastion)
		if err != nil {
			return nil, err
		}
		return struct {
			Target app.PlanTarget `json:"target"`
			At     time.Time      `json:"observed_at"`
			discovery.APTUpdatesSnapshot
		}{input.Target, time.Now().UTC(), updates}, nil
	}, true
}

func (d *dashboard) prepareAPTFix(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Finding      app.APTFixRequest  `json:"finding"`
		SecurityOnly bool               `json:"security_only"`
		Reviewed     app.APTFixCheck    `json:"reviewed,omitempty"`
		Execution    *app.ExecutionSpec `json:"execution,omitempty"`
		UsePolicy    bool               `json:"use_policy,omitempty"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 4096, &input) {
		return nil, false
	}
	if input.UsePolicy && (action != "apt-fix-plan" || input.Execution != nil) {
		http.Error(w, "Choose assisted planning or explicit execution fields.", http.StatusBadRequest)
		return nil, false
	}
	transport, ok := d.transport.(app.APTFixTransport)
	if !ok {
		http.Error(w, "APT fix checks are unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		if action == "apt-fix-plan" {
			if input.UsePolicy {
				return d.app.CreateAssistedAPTFixPlan(ctx, input.Finding, input.Reviewed, input.SecurityOnly, transport)
			}
			return d.app.CreateAPTFixPlan(ctx, input.Finding, input.Reviewed, input.SecurityOnly, input.Execution, transport)
		}
		check, err := d.app.CheckAPTFix(ctx, input.Finding, input.SecurityOnly, transport)
		if err != nil {
			return nil, err
		}
		return struct {
			Finding      app.APTFixRequest `json:"finding"`
			SecurityOnly bool              `json:"security_only"`
			Check        app.APTFixCheck   `json:"check"`
		}{input.Finding, input.SecurityOnly, check}, nil
	}, true
}
