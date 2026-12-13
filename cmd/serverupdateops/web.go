package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/webui"
)

func runWeb(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	if os.Geteuid() == 0 {
		return report(diagnostics, "web", errors.New("run the browser interface as an unprivileged user"))
	}
	if len(args) == 2 && args[0] == "apply-release" {
		a, err := app.FromEnvironment()
		if err == nil {
			err = applyClientRelease(ctx, args[1], a.StateDir)
		}
		if err != nil {
			return report(diagnostics, "web apply-release", err)
		}
		return 0
	}
	if len(args) == 3 && args[0] == "apply-branch" {
		a, err := app.FromEnvironment()
		if err == nil {
			err = applyClientBranch(ctx, args[1], args[2], a.StateDir)
		}
		if err != nil {
			return report(diagnostics, "web apply-branch", err)
		}
		return 0
	}
	if len(args) == 1 {
		switch args[0] {
		case "install-service":
			if err := installWebService(ctx, output, diagnostics); err != nil {
				return report(diagnostics, "web install-service", err)
			}
			return 0
		case "code":
			if err := printWebServiceCode(output, webAccessFile); err != nil {
				return report(diagnostics, "web code", err)
			}
			return 0
		}
	}

	flags := flag.NewFlagSet("web", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	port := flags.Int("port", webui.DefaultPort, "loopback HTTP port (0 selects a free port)")
	service := flags.Bool("service", false, "keep the access code in the user service's runtime directory")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *port < 0 || *port > 65535 || (*service && *port != webui.DefaultPort) {
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		var publishCode func(string) error
		var updater *webui.ClientUpdate
		if *service {
			publishCode = saveWebServiceCode
			updater = newClientUpdater(a.StateDir)
		}
		err = webui.Serve(ctx, a, discovery.SSH{}, output, *port, publishCode, updater)
	}
	if err != nil {
		return report(diagnostics, "web", err)
	}
	return 0
}
