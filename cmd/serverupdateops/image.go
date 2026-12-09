package main

import (
	"encoding/json"
	"io"

	"github.com/mfuryto/serverupdateops/internal/imageassessment"
)

func runImageAssessment(args []string, input io.Reader, output, diagnostics io.Writer) int {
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
