package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runConfigurationBaseline(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.ConfigurationInspector) int {
	action := "config " + args[0]
	fields := args[1:]
	profile := ""
	switch args[0] {
	case "baseline":
		if len(fields) < 1 {
			return invalidCommand(diagnostics)
		}
		action += " " + fields[0]
		switch fields[0] {
		case "capture":
			flags := flag.NewFlagSet(action, flag.ContinueOnError)
			flags.SetOutput(io.Discard)
			flags.StringVar(&profile, "profile", "", "explicit versioned configuration profile")
			if flags.Parse(fields[1:]) != nil || profile == "" || flags.NArg() != 2 {
				return invalidCommand(diagnostics)
			}
			fields = flags.Args()
		case "capture-local":
			flags := flag.NewFlagSet(action, flag.ContinueOnError)
			flags.SetOutput(io.Discard)
			flags.StringVar(&profile, "profile", app.LinuxBaselineProfile, "versioned local configuration profile")
			if flags.Parse(fields[1:]) != nil || flags.NArg() != 1 {
				return invalidCommand(diagnostics)
			}
			fields = flags.Args()
		case "show":
			if len(fields) != 2 {
				return invalidCommand(diagnostics)
			}
			fields = fields[1:]
		default:
			return invalidCommand(diagnostics)
		}
	case "compare", "verify":
		if len(fields) != 1 {
			return invalidCommand(diagnostics)
		}
	default:
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err != nil {
		return report(diagnostics, action, err)
	}
	var result any
	var status int
	switch action {
	case "config baseline capture":
		result, err = a.CaptureConfigurationBaseline(ctx, fields[0], fields[1], profile, transport)
	case "config baseline capture-local":
		result, err = a.CaptureLocalConfigurationBaseline(ctx, fields[0], profile)
	case "config baseline show":
		result, err = a.ConfigurationBaseline(fields[0])
	case "config compare":
		result, err = a.CompareConfigurationBaseline(ctx, fields[0], transport)
	case "config verify":
		var verification app.ConfigurationVerification
		verification, err = a.VerifyConfigurationRemediation(ctx, fields[0], transport)
		result = verification
		if verification.Result != "verified_remediated" {
			status = 1
		}
	}
	if err == nil {
		err = json.NewEncoder(output).Encode(result)
	}
	if err != nil {
		return report(diagnostics, action, err)
	}
	return status
}
