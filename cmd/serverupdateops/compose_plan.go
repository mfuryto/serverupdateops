package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

func runComposePlan(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.ComposeDockerInspector) int {
	if len(args) == 0 {
		return invalidCommand(diagnostics)
	}
	action := args[0]
	command := "compose plan " + action
	fields := args[1:]
	var resolver registry.Client
	switch action {
	case "show":
		if len(fields) != 1 {
			return invalidCommand(diagnostics)
		}
	case "create", "approve":
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		issuer := flags.String("token-origin", "", "allowed separate HTTPS token issuer origin")
		count := 1
		if action == "create" {
			count = 4
		}
		if flags.Parse(fields) != nil || flags.NArg() != count {
			return invalidCommand(diagnostics)
		}
		fields = flags.Args()
		origin, err := registry.ParseTokenOrigin(*issuer)
		if err != nil {
			return report(diagnostics, command, err)
		}
		resolver.TokenOrigin = origin
	default:
		return invalidCommand(diagnostics)
	}

	a, err := app.FromEnvironment()
	if err == nil {
		var result app.ComposePlanRecord
		switch action {
		case "create":
			result, err = a.CreateComposePlan(ctx, fields[0], fields[1], fields[2], fields[3], transport, resolver)
		case "show":
			result, err = a.ComposePlan(fields[0])
		case "approve":
			result, err = a.ApproveComposePlan(ctx, fields[0], transport, resolver)
		}
		if err == nil {
			err = json.NewEncoder(output).Encode(result)
		}
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}
