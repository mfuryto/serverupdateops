package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runPlan(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.APTPlanner) int {
	if len(args) < 2 {
		return invalidCommand(diagnostics)
	}
	var securityOnly bool
	action, parameters := args[0], args[1:]
	switch action {
	case "create":
		flags := flag.NewFlagSet("plan create", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.BoolVar(&securityOnly, "security-only", false, "require a fresh security-pocket source")
		if flags.Parse(parameters) != nil || flags.NArg() != 2 {
			return invalidCommand(diagnostics)
		}
		parameters = flags.Args()
	case "show", "approve":
		if len(parameters) != 1 {
			return invalidCommand(diagnostics)
		}
	default:
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var record app.PlanRecord
		switch action {
		case "create":
			record, err = a.CreatePlan(ctx, parameters[0], parameters[1], securityOnly, transport)
		case "show":
			record, err = a.Plan(parameters[0])
		case "approve":
			record, err = a.ApprovePlan(ctx, parameters[0], transport)
		}
		if err == nil {
			encoder := json.NewEncoder(output)
			encoder.SetIndent("", "  ")
			err = encoder.Encode(record)
		}
	}
	if err != nil {
		return report(diagnostics, "plan "+action, err)
	}
	return 0
}
