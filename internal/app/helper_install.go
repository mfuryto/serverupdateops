package app

import (
	"context"

	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type APTHelperInstaller interface {
	InstallAPTHelper(context.Context, string, string, string, helperbundle.Bundle) (helperbundle.Result, error)
}

// InstallAPTHelper binds the installation to the reviewed route and prevents
// replacement during an active or unresolved APT rollout from this controller.
func (a App) InstallAPTHelper(ctx context.Context, before Host, key string, bundle helperbundle.Bundle, transport APTHelperInstaller) (helperbundle.Result, error) {
	var result helperbundle.Result
	if rolloutwire.ValidateHostKey(key) != nil || !bundle.Valid() {
		return result, helperbundle.ErrBundle
	}
	err := a.rolloutController().TryLock(true, func(local.Tx) error {
		host, err := a.Host(before.ID)
		if err != nil {
			return err
		}
		if host.PlanTarget() != before.PlanTarget() {
			return ErrHostEdited
		}
		var jobs []Rollout
		err = a.StateDir.WithLock(true, func(tx local.Tx) error {
			var readErr error
			jobs, readErr = loadRollouts(tx)
			return readErr
		})
		if err != nil {
			return err
		}
		for _, job := range jobs {
			for _, step := range job.Hosts {
				if step.Host != host.ID {
					continue
				}
				switch step.State {
				case "dispatching", "unknown", "failed", "needs_reboot":
					record, err := a.Plan(step.Plan)
					if err != nil {
						return err
					}
					if record.Plan.Target.Registration == host.Registration {
						return ErrRolloutPaused
					}
				}
			}
		}
		result, err = transport.InstallAPTHelper(ctx, host.Destination, host.Bastion, key, bundle)
		return err
	})
	return result, err
}
