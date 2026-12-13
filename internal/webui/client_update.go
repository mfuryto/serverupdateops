package webui

import (
	"context"
	"net/http"
)

type ClientRelease struct {
	Installed          string            `json:"installed"`
	Latest             string            `json:"latest"`
	Available          bool              `json:"available"`
	Channel            string            `json:"channel,omitempty"`
	Agents             *clientAgentOffer `json:"agents,omitempty"`
	SupportsAgentBatch bool              `json:"-"`
}

type ClientUpdateStatus struct {
	State      string            `json:"state"`
	Version    string            `json:"version,omitempty"`
	Channel    string            `json:"channel,omitempty"`
	Detail     string            `json:"detail,omitempty"`
	AgentBatch *ClientAgentBatch `json:"agent_batch,omitempty"`
}

type ClientUpdate struct {
	Check          func(context.Context) (ClientRelease, error)
	Start          func(context.Context, string, *ClientAgentBatch) error
	Status         func() ClientUpdateStatus
	CheckBranch    func(context.Context, string) (ClientRelease, error)
	StartBranch    func(context.Context, string, string, *ClientAgentBatch) error
	SaveAgentBatch func(previous string, batch *ClientAgentBatch) error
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
		Version       string `json:"approve_version,omitempty"`
		Channel       string `json:"channel,omitempty"`
		ApproveAgents string `json:"approve_agents,omitempty"`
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
		if input.ApproveAgents != "" {
			http.Error(w, "Approve a client version before its host agents.", http.StatusBadRequest)
			return
		}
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
		if release.Available && release.SupportsAgentBatch && d.clientUpdate.SaveAgentBatch != nil {
			release.Agents, _ = d.clientAgentOffer(input.Channel, release.Latest)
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
	if status := d.clientUpdate.Status(); status.State == "installing" ||
		(status.State == "installed" && status.AgentBatch != nil &&
			(status.AgentBatch.State == "pending" || status.AgentBatch.State == "running")) {
		http.Error(w, "Wait for the current client and host agent update to finish.", http.StatusConflict)
		return
	}
	var batch *ClientAgentBatch
	if input.ApproveAgents != "" {
		offer, err := d.clientAgentOffer(input.Channel, input.Version)
		if d.clientUpdate.SaveAgentBatch == nil || err != nil || offer == nil || offer.Digest != input.ApproveAgents {
			http.Error(w, "The enrolled servers changed. Check for updates and review the server list again.", http.StatusConflict)
			return
		}
		batch = &ClientAgentBatch{ID: randomToken(), State: "pending", Targets: offer.targets}
	}
	var err error
	if branch {
		err = d.clientUpdate.StartBranch(r.Context(), input.Channel, input.Version, batch)
	} else {
		err = d.clientUpdate.Start(r.Context(), input.Version, batch)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, d.clientUpdate.Status())
}
