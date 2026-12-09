package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/webui"
)

func runWeb(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	if len(args) != 0 {
		return invalidCommand(diagnostics)
	}
	if os.Geteuid() == 0 {
		return report(diagnostics, "web", errors.New("run the browser interface as an unprivileged user"))
	}
	a, err := app.FromEnvironment()
	if err == nil {
		err = webui.Serve(ctx, a, discovery.SSH{}, output)
	}
	if err != nil {
		return report(diagnostics, "web", err)
	}
	return 0
}
