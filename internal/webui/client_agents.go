// ServerUpdateOps client agent batch protocol 1
package webui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/target"
)

type clientAgentOffer struct {
	Digest  string   `json:"digest"`
	Hosts   []string `json:"hosts"`
	targets []app.PlanTarget
}

// ClientAgentBatch travels with the approved client update across its restart.
// It contains inventory identities and results, never credentials.
type ClientAgentBatch struct {
	ID      string              `json:"id"`
	State   string              `json:"state"`
	Targets []app.PlanTarget    `json:"targets"`
	Results []clientAgentResult `json:"results,omitempty"`
	Current string              `json:"current,omitempty"`
}

type clientAgentResult struct {
	HostID string `json:"host_id"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

func (d *dashboard) clientAgentOffer(channel, version string) (*clientAgentOffer, error) {
	inventory, err := d.app.Inventory()
	if err != nil {
		return nil, err
	}
	offer := &clientAgentOffer{}
	for _, host := range inventory.Hosts {
		if d.app.HasHostAgent(host.PlanTarget()) {
			offer.Hosts = append(offer.Hosts, host.ID)
			offer.targets = append(offer.targets, host.PlanTarget())
		}
	}
	if len(offer.targets) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(struct {
		Channel string
		Version string
		Targets []app.PlanTarget
	}{channel, version, offer.targets})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	offer.Digest = hex.EncodeToString(digest[:])
	return offer, nil
}

func (d *dashboard) resumeClientAgentBatch(ctx context.Context) {
	updater := d.clientUpdate
	if updater == nil || updater.SaveAgentBatch == nil {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		status := updater.Status()
		if status.AgentBatch == nil || (status.State != "installing" && status.State != "installed") {
			return
		}
		if status.State == "installed" {
			channel, revision := currentAgentBatchBuild()
			if revision == "" || status.Channel != channel || status.Version != revision {
				if status.AgentBatch.State == "pending" || status.AgentBatch.State == "running" {
					previous := status.AgentBatch.State
					status.AgentBatch.State = "interrupted"
					_ = updater.SaveAgentBatch(previous, status.AgentBatch)
				}
				return
			}
			select {
			case d.running <- struct{}{}:
				defer func() { <-d.running }()
				d.processClientAgentBatch(ctx, status.AgentBatch, d.updateEnrolledAgent)
				return
			default:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func currentAgentBatchBuild() (channel, version string) {
	if release := InstalledRelease(); release != "" {
		return "", release
	}
	if branch, revision := InstalledBranch(); branch == "main" || branch == "staging" {
		return branch, revision
	}
	return "", ""
}

func (d *dashboard) processClientAgentBatch(ctx context.Context, batch *ClientAgentBatch, update func(context.Context, app.PlanTarget) (string, error)) {
	save := d.clientUpdate.SaveAgentBatch
	switch batch.State {
	case "running":
		// A previous process may have dispatched the current update before
		// exiting. Preserve its evidence and require an explicit status check.
		batch.State = "interrupted"
		_ = save("running", batch)
		return
	case "pending":
		batch.State = "running"
		if save("pending", batch) != nil {
			return
		}
	default:
		return
	}
	for _, target := range batch.Targets {
		if ctx.Err() != nil {
			return
		}
		batch.Current = target.HostID
		if save("running", batch) != nil {
			return
		}
		hostCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		state, err := update(hostCtx, target)
		cancel()
		result := clientAgentResult{HostID: target.HostID, State: state}
		if err != nil {
			result.State, result.Detail = "failed", updateError(err)
		}
		batch.Results = append(batch.Results, result)
		batch.Current = ""
		if save("running", batch) != nil {
			return
		}
	}
	batch.State = "completed"
	_ = save("running", batch)
}

func (d *dashboard) updateEnrolledAgent(ctx context.Context, reviewed app.PlanTarget) (string, error) {
	ssh, ok := d.transport.(discovery.SSH)
	if !ok {
		return "", discovery.ErrAgentUnavailable
	}
	host, err := d.reviewedMaintenanceHost(reviewed)
	if err != nil {
		return "", err
	}
	if !d.app.HasHostAgent(reviewed) {
		return "", app.ErrAgentNotEnrolled
	}
	roles := d.savedPasswordStatus([]app.Host{host})[host.ID]
	roles.Sudo = roles.Sudo && !target.ExplicitRoot(host.Destination)
	if roles.SSH || roles.Sudo {
		password, err := d.readSavedPassword(ctx, host, submittedPassword{SavedSSH: roles.SSH, SavedSudo: roles.Sudo})
		if err != nil {
			if errors.Is(err, errSavedPassword) {
				return "", err
			}
			return "", errKeyring
		}
		passwords := []discovery.Password{password}
		defer clearPasswords(passwords)
		ctx = discovery.WithPasswords(ctx, passwords)
	}
	client, err := d.hostAgentClient(ctx, host)
	if err != nil {
		return "", err
	}
	var protocol string
	if err := client.Call(ctx, "ping", nil, &protocol); err != nil {
		return "", err
	}
	matches, err := ssh.HostAgentMatches(ctx, host.Destination, host.Bastion, client.HostKey)
	if err != nil {
		return "", err
	}
	if matches && protocol == agentwire.ProtocolV13 {
		return "current", nil
	}
	if err := ssh.InstallHostAgent(ctx, host.Destination, host.Bastion, client.HostKey, client.Key); err != nil {
		return "", err
	}
	if err := client.Call(ctx, "ping", nil, &protocol); err != nil {
		return "", err
	}
	if protocol != agentwire.ProtocolV13 {
		return "", discovery.ErrAgentUnavailable
	}
	matches, err = ssh.HostAgentMatches(ctx, host.Destination, host.Bastion, client.HostKey)
	if err != nil {
		return "", err
	}
	if !matches {
		return "", discovery.ErrAgentUnavailable
	}
	return "updated", nil
}
