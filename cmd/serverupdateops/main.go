package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/hostagent"
	"github.com/mfuryto/serverupdateops/internal/ui"
)

const help = `Usage: serverupdateops <command>

  config init       Create the local configuration
  config show       Print validated configuration JSON
  config migrate    Upgrade the supported legacy configuration
  config assess-local
                    Read active kernel settings on this machine
  config assess --profile linux-baseline@1 ID
                    Assess active kernel settings on a registered host
  config baseline capture --profile linux-baseline@1 NAME ID
                    Save a named local configuration baseline
  config baseline capture-local NAME
                    Save a named baseline for this machine
  config baseline show NAME
                    Print a saved baseline
  config compare NAME
                    Compare current evidence with a saved baseline
  config verify NAME
                    Recheck failures recorded in a saved baseline
  schedule check [--at RFC3339] FILE|-
                    Evaluate a local maintenance schedule
  schedule run --profile linux-baseline@1 FILE|- ID
                    Run one read-only assessment in an allowed window
  schedule run-local FILE|-
                    Assess this machine in an allowed window
  schedule history [--format json|text]
                    Show local scheduled assessment history
  state init        Initialize local state
  state status      Print validated state JSON
  state backup      Save a validated local snapshot
  state restore     Replace local state with the validated snapshot
  inventory add [--bastion DESTINATION] [--environment LABEL] [--groups LABELS] [--tags LABELS] ID DESTINATION
                    Register an SSH destination
  inventory import [--apply] FILE
                    Preview or apply a versioned inventory import
  inventory list    Print validated inventory JSON
  inventory discover ID
                    Collect read-only facts from a registered host
  apt assess ID PACKAGE[:ARCH]
                    Read installed package status and cached APT policy
  plan create [--security-only] [--host-key KEY --artifact-sha256 HASH --service UNIT] ID PACKAGE[:ARCH]
                    Save a simulated, expiring APT upgrade plan
  plan show SHA256  Review the full plan and any local approval
  plan approve SHA256
                    Revalidate and approve the exact plan locally
  rollout run CANARY_SHA256 [FOLLOWER_SHA256 ...]
                    Apply approved plans one host at a time, canary first
  rollout status ID     Show the durable rollout record
  rollout reconcile ID  Check the remote result of an interrupted attempt
  rollout continue ID   Continue with pending hosts after verification
  docker inventory ID
                    Read Docker containers, images and Compose membership
  docker compare [--token-origin HTTPS_ORIGIN] ID CONTAINER IMAGE
                    Compare a local container image to a registry platform digest
  compose register [--replace] ID PROJECT DIRECTORY FILE [FILE ...]
                    Register canonical Compose files and their SHA-256 hashes
  compose list      Print registered Compose projects
  compose compare [--token-origin HTTPS_ORIGIN] ID PROJECT CONTAINER IMAGE
                    Verify Compose membership and compare a registry digest
  intelligence trust FEED ED25519_BASE64
                    Pin a public signing key for a feed
  intelligence import FILE|-
                    Verify and activate a local signed vulnerability bundle
  intelligence status FEED
                    Show active bundle provenance and freshness
  intelligence fetch DISTRIBUTION RELEASE
                    Fetch and activate official vendor vulnerability data
  intelligence vendor-status DISTRIBUTION RELEASE
                    Show the active vendor snapshot and freshness
  intelligence assess [--feed FEED] ID
                    Match installed packages locally against active intelligence
  compose plan create [--token-origin HTTPS_ORIGIN] ID PROJECT CONTAINER IMAGE@SHA256
                    Save a read-only plan for one registered service
  compose plan show SHA256
                    Review the exact plan and local approval
  compose plan approve [--token-origin HTTPS_ORIGIN] SHA256
                    Revalidate and record local approval
  compose rollout run [--token-origin HTTPS_ORIGIN] SHA256
                    Apply one approved plan and verify the replacement service
  compose rollout status SHA256
                    Show the durable rollout record
  compose rollout reconcile SHA256
                    Observe an interrupted replacement without changing the service
  compose rollout rollback SHA256
                    Explicitly restore the prior image and verify its health
  image scan --db-dir DIR SHA256_DIGEST OCI_LAYOUT
                    Verify a platform manifest and scan it with a fresh offline Trivy database
  image assess SHA256_DIGEST FILE|-
                    Read local CycloneDX image and vulnerability evidence
  sbom inspect FILE|-
                    Read local CycloneDX inventory and reported findings
  central serve --cert FILE --key FILE --client-ca FILE --identities FILE
                    Start the loopback central lab API
  central work --cert FILE --key FILE --server-ca FILE
                    Claim and run one read-only lab assessment
  central backup ABSOLUTE_DIRECTORY NAME
                    Save a validated private snapshot of the central journal
  central restore ABSOLUTE_DIRECTORY NAME
                    Restore into an empty central state directory
  web [--port PORT] Open the local dashboard (default port 8765)
  web install-service
                    Install and start the dashboard as a systemd user service
  web code          Print the running user service's access code
  web maintenance-code
                    Print the running user service's separate maintenance code
  tui               Open the interactive local status view
  help              Show this help
`

func main() {
	args := os.Args[1:]
	if handled, success := discovery.SSHAskpass(args, os.Stdout); handled {
		if success {
			return
		}
		os.Exit(1)
	}
	ctx := context.Background()
	stop := func() {}
	if (len(args) != 0 && args[0] == "web") || (len(args) >= 2 && ((args[0] == "inventory" && args[1] == "discover") ||
		(args[0] == "config" && (args[1] == "assess" || args[1] == "baseline" || args[1] == "compare" || args[1] == "verify")) || (args[0] == "apt" && args[1] == "assess") ||
		(args[0] == "plan" && (args[1] == "create" || args[1] == "approve")) || args[0] == "rollout" || args[0] == "docker" || args[0] == "compose" || args[0] == "intelligence" || args[0] == "image" || args[0] == "schedule" || args[0] == "central")) {
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	}
	status := run(ctx, args, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(status)
}

func run(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer) int {
	if len(args) == 1 && args[0] == "agent-rpc" {
		if err := hostagent.Serve(ctx, input, output); err != nil {
			return report(diagnostics, "agent request", err)
		}
		return 0
	}
	if len(args) == 2 && args[0] == "agent-worker" {
		if err := hostagent.Worker(ctx, args[1]); err != nil {
			return report(diagnostics, "agent worker", err)
		}
		return 0
	}
	if len(args) != 0 && args[0] == "web" {
		return runWeb(ctx, args[1:], output, diagnostics)
	}
	if len(args) != 0 && args[0] == "inventory" {
		return runInventory(ctx, args[1:], input, output, diagnostics, discovery.SSH{})
	}
	if len(args) != 0 && args[0] == "apt" {
		return runAPT(ctx, args[1:], output, diagnostics, discovery.SSH{})
	}
	if len(args) != 0 && args[0] == "plan" {
		return runPlan(ctx, args[1:], output, diagnostics, discovery.SSH{})
	}
	if len(args) != 0 && args[0] == "rollout" {
		return runRollout(ctx, args[1:], output, diagnostics, discovery.SSH{})
	}
	if len(args) != 0 && args[0] == "docker" {
		return runDocker(ctx, args[1:], output, diagnostics, discovery.SSH{})
	}
	if len(args) != 0 && args[0] == "compose" {
		return runCompose(ctx, args[1:], output, diagnostics, discovery.SSH{})
	}
	if len(args) != 0 && args[0] == "intelligence" {
		return runIntelligence(ctx, args[1:], input, output, diagnostics)
	}
	if len(args) != 0 && (args[0] == "image" || args[0] == "sbom") {
		return runImageAssessment(ctx, args, input, output, diagnostics)
	}
	if len(args) >= 2 && args[0] == "config" {
		switch args[1] {
		case "assess-local":
			return runLocalConfigurationAssessment(args[2:], output, diagnostics)
		case "assess":
			return runConfigurationAssessment(ctx, args[2:], output, diagnostics, discovery.SSH{})
		case "baseline", "compare", "verify":
			return runConfigurationBaseline(ctx, args[1:], output, diagnostics, discovery.SSH{})
		}
	}
	if len(args) != 0 && args[0] == "schedule" {
		return runSchedule(ctx, args[1:], input, output, diagnostics)
	}
	if len(args) != 0 && args[0] == "central" {
		return runCentral(ctx, args[1:], output, diagnostics)
	}
	command := strings.Join(args, " ")
	switch command {
	case "", "help", "--help", "-h":
		if _, err := io.WriteString(output, help); err != nil {
			return report(diagnostics, "help", err)
		}
		return 0
	case "config init", "config show", "config migrate", "state init",
		"state status", "state backup", "state restore", "tui":
		// Recognize commands before resolving local storage.
		if len(args) == strings.Count(command, " ")+1 {
			break
		}
		fallthrough
	default:
		return invalidCommand(diagnostics)
	}
	a, err := app.FromEnvironment()
	if err == nil {
		err = execute(ctx, a, command, input, output)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}

func execute(ctx context.Context, a app.App, command string, input io.Reader, output io.Writer) error {
	switch command {
	case "config init":
		return a.InitConfig()
	case "config show":
		config, err := a.Config()
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(config)
	case "config migrate":
		return a.MigrateConfig()
	case "state init":
		return a.InitState()
	case "state status":
		state, err := a.State()
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(state)
	case "state backup":
		return a.BackupState()
	case "state restore":
		return a.RestoreState()
	case "tui":
		return ui.Run(ctx, a, discovery.SSH{}, input, output)
	}
	return errors.New("invalid command")
}

func invalidCommand(diagnostics io.Writer) int {
	fmt.Fprintln(diagnostics, "Invalid command. Run serverupdateops help.")
	return 2
}

func report(out io.Writer, command string, err error) int {
	if errors.Is(err, os.ErrNotExist) {
		err = fmt.Errorf("%w (initialize the relevant store or check that a backup exists)", err)
	}
	fmt.Fprintf(out, "serverupdateops %s: %v\n", command, err)
	return 1
}
