package webui

import (
	"context"
	"net/http"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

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
	if !input.Bundle.Valid() || input.Confirm != input.Bundle.Digest || rolloutwire.ValidateHostKey(input.Key) != nil {
		http.Error(w, "Review the signed bundle digest and enter an independently verified Ed25519 SSH host key.", http.StatusBadRequest)
		return nil, false
	}
	transport, ok := d.transport.(app.APTHelperInstaller)
	if !ok {
		http.Error(w, "APT helper installation transport is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	reviewed := app.Host{ID: input.HostID, Destination: input.Destination, Bastion: input.Bastion}
	return func(ctx context.Context) (any, error) {
		return d.app.InstallAPTHelper(ctx, reviewed, input.Key, input.Bundle, transport)
	}, true
}
