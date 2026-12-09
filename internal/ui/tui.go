// Package ui provides the interactive terminal view of the local application.
package ui

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func Run(a app.App, input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 256), 256)
	for {
		config, err := a.Config()
		if err != nil {
			return fmt.Errorf("read configuration: %w", err)
		}
		state, err := a.State()
		if err != nil {
			return fmt.Errorf("read state: %w", err)
		}
		if _, err := fmt.Fprintf(output, "ServerUpdateOps\nLocal state initialized: %s\n", state.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")); err != nil {
			return err
		}
		if !config.CompactView {
			if _, err := fmt.Fprintf(output, "Configuration schema: %d\nState schema: %d\n", config.SchemaVersion, state.SchemaVersion); err != nil {
				return err
			}
		}
		for {
			if _, err := fmt.Fprint(output, "[r] Refresh  [q] Quit\n> "); err != nil {
				return err
			}
			if !scanner.Scan() {
				return scanner.Err()
			}
			switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
			case "q":
				return nil
			case "r":
			default:
				if _, err := fmt.Fprintln(output, "Choose r or q."); err != nil {
					return err
				}
				continue
			}
			break
		}
	}
}
