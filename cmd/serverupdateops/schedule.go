package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/ui"
)

func runSchedule(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "run":
			return runScheduledAssessment(ctx, args[1:], input, output, diagnostics, discovery.SSH{}, false)
		case "run-local":
			return runScheduledAssessment(ctx, args[1:], input, output, diagnostics, discovery.SSH{}, true)
		case "history":
			return runScheduleHistory(args[1:], output, diagnostics)
		}
	}
	return runScheduleCheck(args, input, output, diagnostics)
}

func runScheduleCheck(args []string, input io.Reader, output, diagnostics io.Writer) int {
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
	policy, err := readScheduleInput(flags.Arg(0), input)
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

func readScheduleInput(path string, input io.Reader) (app.MaintenanceSchedule, error) {
	if path != "-" {
		file, err := openRegularInput(path, "schedule input")
		if err != nil {
			return app.MaintenanceSchedule{}, err
		}
		defer file.Close()
		input = file
	}
	return app.ReadMaintenanceSchedule(input)
}

func runScheduledAssessment(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer, observer app.ConfigurationInspector, localMode bool) int {
	command, expected, defaultProfile := "schedule run", 2, ""
	if localMode {
		command, expected, defaultProfile = "schedule run-local", 1, app.LinuxBaselineProfile
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", defaultProfile, "versioned configuration profile")
	if flags.Parse(args) != nil || flags.NArg() != expected || *profile == "" {
		return invalidCommand(diagnostics)
	}
	policy, err := readScheduleInput(flags.Arg(0), input)
	if err != nil {
		return report(diagnostics, command, err)
	}
	a, err := app.FromEnvironment()
	if err != nil {
		return report(diagnostics, command, err)
	}
	var result app.ScheduledAssessmentRun
	var runErr error
	if localMode {
		result, runErr = a.RunScheduledLocalAssessment(ctx, policy, *profile)
	} else {
		result, runErr = a.RunScheduledAssessment(ctx, policy, flags.Arg(1), *profile, observer)
	}
	if runErr == nil || result.Job != nil {
		if err := json.NewEncoder(output).Encode(result); err != nil {
			return report(diagnostics, command, err)
		}
	}
	if runErr != nil {
		return report(diagnostics, command, runErr)
	}
	if !result.Schedule.Allowed {
		return 1
	}
	return 0
}

func runScheduleHistory(args []string, output, diagnostics io.Writer) int {
	const command = "schedule history"
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "json", "output format (json or text)")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*format != "json" && *format != "text") {
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err != nil {
		return report(diagnostics, command, err)
	}
	history, err := a.ScheduledAssessmentHistory()
	if err != nil {
		return report(diagnostics, command, err)
	}
	if *format == "text" {
		err = ui.WriteScheduledHistory(output, history)
	} else {
		err = json.NewEncoder(output).Encode(history)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}
