package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

func runDocker(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.DockerInspector) int {
	if len(args) == 0 {
		return invalidCommand(diagnostics)
	}
	if args[0] == "compare" {
		return runImageComparison(ctx, "docker", args[1:], output, diagnostics,
			func(ctx context.Context, a app.App, fields []string, resolver registry.Resolver) (app.ImageComparison, error) {
				return a.CompareDockerImage(ctx, fields[0], fields[1], fields[2], transport, resolver)
			})
	}
	if len(args) != 2 || args[0] != "inventory" {
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var result app.HostDockerInventory
		result, err = a.DockerInventory(ctx, args[1], transport)
		if err == nil {
			err = json.NewEncoder(output).Encode(result)
		}
	}
	if err != nil {
		return report(diagnostics, "docker inventory", err)
	}
	return 0
}

func runCompose(ctx context.Context, args []string, output, diagnostics io.Writer, transport app.ComposeDockerInspector) int {
	if len(args) == 0 {
		return invalidCommand(diagnostics)
	}
	switch args[0] {
	case "plan":
		return runComposePlan(ctx, args[1:], output, diagnostics, transport)
	case "rollout":
		return runComposeRollout(ctx, args[1:], output, diagnostics, transport)
	case "compare":
		return runImageComparison(ctx, "compose", args[1:], output, diagnostics,
			func(ctx context.Context, a app.App, fields []string, resolver registry.Resolver) (app.ImageComparison, error) {
				return a.CompareComposeImage(ctx, fields[0], fields[1], fields[2], fields[3], transport, resolver)
			})
	case "register":
		flags := flag.NewFlagSet("compose register", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		replace := flags.Bool("replace", false, "replace an existing registration after review")
		if flags.Parse(args[1:]) != nil || flags.NArg() < 4 {
			return invalidCommand(diagnostics)
		}
		a, err := app.FromEnvironment()
		if err == nil {
			var project app.ComposeProject
			project, err = a.RegisterCompose(ctx, flags.Arg(0), flags.Arg(1), flags.Arg(2), flags.Args()[3:], *replace, transport)
			if err == nil {
				err = json.NewEncoder(output).Encode(project)
			}
		}
		if err != nil {
			return report(diagnostics, "compose register", err)
		}
	case "list":
		if len(args) != 1 {
			return invalidCommand(diagnostics)
		}
		a, err := app.FromEnvironment()
		if err == nil {
			var projects app.ComposeProjects
			projects, err = a.ComposeProjects()
			if err == nil {
				err = json.NewEncoder(output).Encode(projects)
			}
		}
		if err != nil {
			return report(diagnostics, "compose list", err)
		}
	default:
		return invalidCommand(diagnostics)
	}
	return 0
}

func runImageComparison(ctx context.Context, command string, args []string, output, diagnostics io.Writer,
	compare func(context.Context, app.App, []string, registry.Resolver) (app.ImageComparison, error),
) int {
	flags := flag.NewFlagSet(command+" compare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	issuer := flags.String("token-origin", "", "allowed separate HTTPS token issuer origin")
	count := 3
	if command == "compose" {
		count = 4
	}
	if flags.Parse(args) != nil || flags.NArg() != count {
		return invalidCommand(diagnostics)
	}
	origin, err := registry.ParseTokenOrigin(*issuer)
	if err != nil {
		return report(diagnostics, command+" compare", err)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var result app.ImageComparison
		result, err = compare(ctx, a, flags.Args(), registry.Client{TokenOrigin: origin})
		if err == nil {
			err = json.NewEncoder(output).Encode(result)
		}
	}
	if err != nil {
		return report(diagnostics, command+" compare", err)
	}
	return 0
}
