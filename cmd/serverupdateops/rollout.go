package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runRollout(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.HostKeyPinner) int {
	if len(args) < 2 || (args[0] != "run" && len(args) != 2) {
		return invalidCommand(diagnostics)
	}
	action := args[0]
	a, err := app.FromEnvironment()
	var job app.Rollout
	if err == nil {
		switch action {
		case "run":
			job, err = a.StartRollout(ctx, args[1:], transport)
		case "status":
			job, err = a.RolloutStatus(args[1])
		case "reconcile":
			job, err = a.ReconcileRollout(ctx, args[1], transport)
		case "continue":
			job, err = a.ContinueRollout(ctx, args[1], transport)
		default:
			return invalidCommand(diagnostics)
		}
	}
	if job.ID != "" {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		if writeErr := encoder.Encode(job); err == nil {
			err = writeErr
		}
	}
	if err != nil {
		return report(diagnostics, "rollout "+action, err)
	}
	return 0
}
