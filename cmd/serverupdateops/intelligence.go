package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func runIntelligence(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer) int {
	if len(args) == 0 {
		return invalidCommand(diagnostics)
	}
	var feed string
	switch args[0] {
	case "assess":
		flags := flag.NewFlagSet("intelligence assess", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.StringVar(&feed, "feed", "", "operator-signed intelligence feed")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 1 {
			return invalidCommand(diagnostics)
		}
		args = []string{"assess", flags.Arg(0)}
	case "trust", "fetch", "vendor-status":
		if len(args) != 3 {
			return invalidCommand(diagnostics)
		}
	case "import", "status":
		if len(args) != 2 {
			return invalidCommand(diagnostics)
		}
	default:
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		err = executeIntelligence(ctx, a, args, feed, input, output)
	}
	if err != nil {
		return report(diagnostics, "intelligence "+args[0], err)
	}
	return 0
}

func executeIntelligence(ctx context.Context, a app.App, args []string, feed string, input io.Reader, output io.Writer) error {
	var result any
	var err error
	switch args[0] {
	case "trust":
		return a.TrustIntelligence(args[1], args[2])
	case "status":
		result, err = a.IntelligenceStatus(args[1])
	case "vendor-status":
		result, err = a.VendorIntelligenceStatus(args[1], args[2])
	case "fetch":
		result, err = a.FetchVendorIntelligence(ctx, args[1], args[2])
	case "assess":
		result, err = a.AssessIntelligence(ctx, args[1], feed, discovery.SSH{})
	case "import":
		if args[1] != "-" {
			file, err := openRegularInput(args[1], "intelligence input")
			if err != nil {
				return err
			}
			defer file.Close()
			input = file
		}
		result, err = a.ImportIntelligence(input)
	default:
		return errors.New("invalid intelligence command")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}
