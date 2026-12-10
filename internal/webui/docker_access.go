package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var errDockerAccessReview = errors.New("review Docker access again before authorizing the group change")

type dockerAccessReview struct {
	Target app.PlanTarget `json:"target"`
	discovery.DockerAccess
	Reference      string                 `json:"reference,omitempty"`
	Expires        time.Time              `json:"expires_at,omitzero"`
	Inventory      *dockerUpdateInventory `json:"inventory,omitempty"`
	InventoryError string                 `json:"inventory_error,omitempty"`
	hostKey        string
}

type dockerAccessTransport interface {
	InspectDockerAccess(context.Context, string, string, string) (discovery.DockerAccess, error)
	GrantDockerAccess(context.Context, string, string, string, discovery.DockerAccess) (discovery.DockerAccess, error)
}

func (d *dashboard) prepareDockerAccess(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	transport, ok := d.transport.(dockerAccessTransport)
	if !ok {
		http.Error(w, "Docker access management is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	if action == "docker-access-review" {
		input := struct {
			*operationPasswords
			Target app.PlanTarget `json:"target"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 2048, &input) {
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			d.operations.mu.Lock()
			d.operations.dockerAccess = nil
			d.operations.mu.Unlock()
			host, err := d.reviewedMaintenanceHost(input.Target)
			if err != nil {
				return nil, err
			}
			key, err := app.EffectiveHostKey(ctx, host, transport)
			if err != nil {
				return nil, err
			}
			observation, err := transport.InspectDockerAccess(ctx, host.Destination, host.Bastion, key)
			if err != nil {
				return nil, err
			}
			review := dockerAccessReview{Target: input.Target, DockerAccess: observation, hostKey: key}
			if observation.State == "eligible" {
				var nonce [32]byte
				rand.Read(nonce[:])
				review.Reference = hex.EncodeToString(nonce[:])
				review.Expires = time.Now().UTC().Add(5 * time.Minute)
				d.operations.mu.Lock()
				d.operations.dockerAccess = &review
				d.operations.mu.Unlock()
			}
			return review, nil
		}, true
	}
	input := struct {
		*operationPasswords
		Reference string `json:"reference"`
		Confirm   string `json:"confirm"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 1024, &input) {
		return nil, false
	}
	if !rolloutwire.ValidDigest(input.Reference) || input.Confirm != input.Reference {
		http.Error(w, errUpdateConfirmation.Error(), http.StatusBadRequest)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		d.operations.mu.Lock()
		review := d.operations.dockerAccess
		if review != nil && review.Reference == input.Reference {
			d.operations.dockerAccess = nil
		}
		d.operations.mu.Unlock()
		if review == nil || review.Reference != input.Reference || !time.Now().Before(review.Expires) {
			return nil, errDockerAccessReview
		}
		host, err := d.reviewedMaintenanceHost(review.Target)
		if err != nil {
			return nil, err
		}
		key, err := app.EffectiveHostKey(ctx, host, transport)
		if err != nil {
			return nil, err
		}
		if key != review.hostKey {
			return nil, app.ErrHostEdited
		}
		observed, err := transport.GrantDockerAccess(ctx, host.Destination, host.Bastion, key, review.DockerAccess)
		if err != nil {
			return nil, err
		}
		result := dockerAccessReview{Target: review.Target, DockerAccess: observed}
		if inspector, ok := transport.(app.DockerInspector); ok {
			inventory, err := d.dockerUpdateInventory(ctx, review.Target, inspector)
			if err != nil {
				result.InventoryError = updateError(err)
			} else {
				result.Inventory = &inventory
			}
		}
		return result, nil
	}, true
}

func (d *dashboard) reviewedMaintenanceHost(target app.PlanTarget) (app.Host, error) {
	host, err := d.app.Host(target.HostID)
	if err != nil {
		return app.Host{}, err
	}
	if host.Destination != target.Destination || host.Bastion != target.Bastion {
		return app.Host{}, app.ErrHostEdited
	}
	return host, nil
}
