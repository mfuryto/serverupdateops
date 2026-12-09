package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runAPT(ctx context.Context, args []string, output, diagnostics io.Writer, ssh app.APTAssessor) int {
	if len(args) != 3 || args[0] != "assess" {
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var result app.HostAPTAssessment
		result, err = a.AssessAPT(ctx, args[1], args[2], ssh)
		if err == nil {
			err = json.NewEncoder(output).Encode(result)
		}
	}
	if err != nil {
		return report(diagnostics, "apt assess", err)
	}
	return 0
}
