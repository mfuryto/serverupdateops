package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/ui"
)

const help = `Usage: serverupdateops <command>

  config init       Create the local configuration
  config show       Print validated configuration JSON
  config migrate    Upgrade the supported legacy configuration
  state init        Initialize local state
  state status      Print validated state JSON
  state backup      Save a validated local snapshot
  state restore     Replace local state with the validated snapshot
  tui               Open the interactive local status view
  help              Show this help
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, input io.Reader, output, diagnostics io.Writer) int {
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
		fmt.Fprintln(diagnostics, "Invalid command. Run serverupdateops help.")
		return 2
	}
	a, err := app.FromEnvironment()
	if err == nil {
		err = execute(a, command, input, output)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}

func execute(a app.App, command string, input io.Reader, output io.Writer) error {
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
		return ui.Run(a, input, output)
	}
	return errors.New("invalid command")
}

func report(out io.Writer, command string, err error) int {
	if errors.Is(err, os.ErrNotExist) {
		err = fmt.Errorf("%w (initialize the relevant store or check that a backup exists)", err)
	}
	fmt.Fprintf(out, "serverupdateops %s: %v\n", command, err)
	return 1
}
