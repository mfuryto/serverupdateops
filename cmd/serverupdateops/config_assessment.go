package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runConfigurationAssessment(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.ConfigurationInspector) int {
	flags := flag.NewFlagSet("config assess", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", "", "explicit versioned configuration profile")
	if flags.Parse(args) != nil || flags.NArg() != 1 || *profile == "" {
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var result app.ConfigurationAssessment
		result, err = a.AssessConfiguration(ctx, flags.Arg(0), *profile, transport)
		if err == nil {
			err = json.NewEncoder(output).Encode(result)
		}
	}
	if err != nil {
		return report(diagnostics, "config assess", err)
	}
	return 0
}

func runLocalConfigurationAssessment(args []string, output, diagnostics io.Writer) int {
	const command = "config assess-local"
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", app.LinuxBaselineProfile, "versioned configuration profile")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalidCommand(diagnostics)
	}
	result, err := app.AssessLocalConfiguration(*profile)
	if err == nil {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(result)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}
