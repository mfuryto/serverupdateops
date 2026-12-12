package webui

import (
	"context"
	"net/http"
)

type ClientRelease struct {
	Installed string `json:"installed"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
}

type ClientUpdateStatus struct {
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type ClientUpdate struct {
	Check  func(context.Context) (ClientRelease, error)
	Start  func(context.Context, string) error
	Status func() ClientUpdateStatus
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
	}
	if !readJSON(w, r, 256, &input) {
		return
	}
	if input.Version == "" {
		release, err := d.clientUpdate.Check(r.Context())
		if err != nil {
			http.Error(w, "The latest stable release could not be checked. Try again.", http.StatusBadGateway)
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
	if err := d.clientUpdate.Start(r.Context(), input.Version); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, d.clientUpdate.Status())
}
