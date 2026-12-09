package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runDocker(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.DockerInspector) int {
	if len(args) != 2 || args[0] != "inventory" {
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var result app.HostDockerInventory
		result, err = a.DockerInventory(ctx, args[1], transport)
		if err == nil {
			err = json.NewEncoder(output).Encode(result)
		}
	}
	if err != nil {
		return report(diagnostics, "docker inventory", err)
	}
	return 0
}
