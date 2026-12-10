package webui

import (
	"context"
	"net/http"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

func (d *dashboard) prepareDockerRollout(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	transport, ok := d.transport.(app.DockerUpdateTransport)
	if !ok {
		http.Error(w, "Standalone Docker update transport is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	if action == "docker-plan" {
		input := struct {
			*operationPasswords
			Target      app.PlanTarget `json:"target"`
			Container   string         `json:"container"`
			Image       string         `json:"image"`
			Tracking    string         `json:"tracking"`
			HostKey     string         `json:"host_key"`
			TokenOrigin string         `json:"token_origin,omitempty"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 4096, &input) {
			return nil, false
		}
		if !rolloutwire.ValidDigest(input.Container) || (input.HostKey != "" && rolloutwire.ValidateHostKey(input.HostKey) != nil) {
			http.Error(w, "Select a container and use a verified Ed25519 SSH host key.", http.StatusBadRequest)
			return nil, false
		}
		resolver, ok := d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			key := input.HostKey
			if key == "" {
				host, err := d.reviewedMaintenanceHost(input.Target)
				if err != nil {
					return nil, err
				}
				key, err = app.EffectiveHostKey(ctx, host, transport)
				if err != nil {
					return nil, err
				}
			}
			return d.app.CreateDockerUpdate(ctx, input.Target, input.Container, input.Image, input.Tracking, key, transport, resolver)
		}, true
	}
	input := struct {
		*operationPasswords
		ID      string `json:"id"`
		Confirm string `json:"confirm,omitempty"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 1024, &input) {
		return nil, false
	}
	if !rolloutwire.ValidDigest(input.ID) ||
		((action == "docker-approve" || action == "docker-start") && input.Confirm != input.ID) {
		http.Error(w, errUpdateConfirmation.Error(), http.StatusBadRequest)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		if action == "docker-show" {
			return d.app.DockerUpdate(input.ID)
		}
		record, err := d.app.ManageDockerUpdate(ctx, input.ID, strings.TrimPrefix(action, "docker-"), transport)
		if record.Digest == "" {
			return nil, err
		}
		return record, err
	}, true
}
