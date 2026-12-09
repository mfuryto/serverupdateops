package main

import (
	"encoding/json"
	"flag"
	"io"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runSchedule(args []string, input io.Reader, output, diagnostics io.Writer) int {
	const command = "schedule check"
	if len(args) == 0 || args[0] != "check" {
		return invalidCommand(diagnostics)
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	at := flags.String("at", "", "evaluate at an RFC 3339 timestamp")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 1 {
		return invalidCommand(diagnostics)
	}
	now := time.Now()
	if *at != "" {
		var err error
		now, err = time.Parse(time.RFC3339, *at)
		if err != nil {
			return report(diagnostics, command, err)
		}
	}
	if path := flags.Arg(0); path != "-" {
		file, err := openRegularInput(path, "schedule input")
		if err != nil {
			return report(diagnostics, command, err)
		}
		defer file.Close()
		input = file
	}
	policy, err := app.ReadMaintenanceSchedule(input)
	if err != nil {
		return report(diagnostics, command, err)
	}
	decision, err := policy.Evaluate(now)
	if err == nil {
		err = json.NewEncoder(output).Encode(decision)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	if !decision.Allowed {
		return 1
	}
	return 0
}
