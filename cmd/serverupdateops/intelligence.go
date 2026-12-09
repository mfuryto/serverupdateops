package main

import (
	"encoding/json"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runIntelligence(args []string, input io.Reader, output, diagnostics io.Writer) int {
	if len(args) == 0 {
		return invalidCommand(diagnostics)
	}
	switch args[0] {
	case "trust":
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
		err = executeIntelligence(a, args, input, output)
	}
	if err != nil {
		return report(diagnostics, "intelligence "+args[0], err)
	}
	return 0
}

func executeIntelligence(a app.App, args []string, input io.Reader, output io.Writer) error {
	if args[0] == "trust" {
		return a.TrustIntelligence(args[1], args[2])
	}
	var result app.IntelligenceStatus
	var err error
	if args[0] == "status" {
		result, err = a.IntelligenceStatus(args[1])
	} else {
		if args[1] != "-" {
			file, err := openRegularInput(args[1], "intelligence input")
			if err != nil {
				return err
			}
			defer file.Close()
			input = file
		}
		result, err = a.ImportIntelligence(input)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}
