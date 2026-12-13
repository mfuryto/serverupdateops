package webui

import (
	"context"
	"net/http"
)

type ClientRelease struct {
	Installed string `json:"installed"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
	Channel   string `json:"channel,omitempty"`
}

type ClientUpdateStatus struct {
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
	Channel string `json:"channel,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type ClientUpdate struct {
	Check       func(context.Context) (ClientRelease, error)
	Start       func(context.Context, string) error
	Status      func() ClientUpdateStatus
	CheckBranch func(context.Context, string) (ClientRelease, error)
	StartBranch func(context.Context, string, string) error
}

func (d *dashboard) clientUpdateRequest(w http.ResponseWriter, r *http.Request, sameOrigin bool) {
	if d.clientUpdate == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if d.authorize(w, r) {
			writeJSON(w, d.clientUpdate.Status())
		}
		return
	}
	if !acceptMethod(w, r, http.MethodPost) || !d.authorize(w, r) {
		return
	}
	if !sameOrigin {
		http.Error(w, "A same-origin request is required.", http.StatusForbidden)
		return
	}
	var input struct {
		Version string `json:"approve_version,omitempty"`
		Channel string `json:"channel,omitempty"`
	}
	if !readJSON(w, r, 256, &input) {
		return
	}
	branch := input.Channel != "" && input.Channel != "stable"
	if branch && ((input.Channel != "main" && input.Channel != "staging") || d.clientUpdate.CheckBranch == nil || d.clientUpdate.StartBranch == nil) {
		http.Error(w, "Choose a supported client update channel.", http.StatusBadRequest)
		return
	}
	if input.Version == "" {
		var release ClientRelease
		var err error
		if branch {
			release, err = d.clientUpdate.CheckBranch(r.Context(), input.Channel)
		} else {
			release, err = d.clientUpdate.Check(r.Context())
		}
		if err != nil {
			http.Error(w, "The selected update channel could not be checked.", http.StatusBadGateway)
			return
		}
		writeJSON(w, release)
		return
	}
	select {
	case d.running <- struct{}{}:
		defer func() { <-d.running }()
	default:
		http.Error(w, "Wait for the current operation to finish before updating this client.", http.StatusConflict)
		return
	}
	var err error
	if branch {
		err = d.clientUpdate.StartBranch(r.Context(), input.Channel, input.Version)
	} else {
		err = d.clientUpdate.Start(r.Context(), input.Version)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, d.clientUpdate.Status())
}
