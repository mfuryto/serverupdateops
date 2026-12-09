package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

func runComposeRollout(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.ComposeDockerInspector) int {
	if len(args) == 0 {
		return invalidCommand(diagnostics)
	}
	action := args[0]
	command := "compose rollout " + action
	fields := args[1:]
	var resolver registry.Client
	switch action {
	case "status", "reconcile", "rollback":
		if len(fields) != 1 {
			return invalidCommand(diagnostics)
		}
	case "run":
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		issuer := flags.String("token-origin", "", "allowed separate HTTPS token issuer origin")
		if flags.Parse(fields) != nil || flags.NArg() != 1 {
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
	if err != nil {
		return report(diagnostics, command, err)
	}
	var result app.ComposeRollout
	if action == "status" {
		result, err = a.ComposeRolloutStatus(fields[0])
	} else {
		executor, ok := transport.(app.ComposeExecutionTransport)
		if !ok {
			return report(diagnostics, command, errors.New("transport does not support Compose execution"))
		}
		switch action {
		case "run":
			result, err = a.StartComposeRollout(ctx, fields[0], executor, resolver)
		case "reconcile":
			result, err = a.ReconcileComposeRollout(ctx, fields[0], executor)
		case "rollback":
			result, err = a.RollbackComposeRollout(ctx, fields[0], executor)
		}
	}
	if err == nil {
		err = json.NewEncoder(output).Encode(result)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}
