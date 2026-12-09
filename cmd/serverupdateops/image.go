package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/imageassessment"
)

func runImageAssessment(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer) int {
	if len(args) >= 2 && args[0] == "image" && args[1] == "scan" {
		return scanImage(ctx, args[2:], output, diagnostics)
	}
	var digest, path string
	var command string
	switch {
	case len(args) == 4 && args[0] == "image" && args[1] == "assess":
		command, digest, path = "image assess", args[2], args[3]
		if digest == "" {
			return report(diagnostics, command, imageassessment.ErrDigest)
		}
	case len(args) == 3 && args[0] == "sbom" && args[1] == "inspect":
		command, path = "sbom inspect", args[2]
	default:
		return invalidCommand(diagnostics)
	}
	if path != "-" {
		file, err := openRegularInput(path, "CycloneDX input")
		if err != nil {
			return report(diagnostics, command, err)
		}
		defer file.Close()
		input = file
	}
	result, err := imageassessment.ReadCycloneDX(input, digest)
	if err == nil {
		err = json.NewEncoder(output).Encode(result)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}

func scanImage(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("image scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	database := flags.String("db-dir", "", "directory containing Trivy metadata.json and trivy.db")
	if flags.Parse(args) != nil || flags.NArg() != 2 || *database == "" {
		return invalidCommand(diagnostics)
	}
	result, err := imageassessment.ScanImage(ctx, flags.Arg(1), flags.Arg(0), *database)
	if err == nil {
		err = json.NewEncoder(output).Encode(result)
	}
	if err != nil {
		return report(diagnostics, "image scan", err)
	}
	return 0
}
