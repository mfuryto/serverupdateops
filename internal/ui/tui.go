// Package ui provides the interactive terminal view of the local application.
package ui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func Run(ctx context.Context, a app.App, transport app.Discoverer, input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 256), 256)
	if err := render(ctx, a, output); err != nil {
		return err
	}
	for {
		if _, err := fmt.Fprint(output, "[r] Refresh  [d ID] Discover host  [j] Job history  [q] Quit\n> "); err != nil {
			return err
		}
		if !scanner.Scan() {
			return scanner.Err()
		}
		args := strings.Fields(scanner.Text())
		switch {
		case len(args) == 1 && strings.EqualFold(args[0], "q"):
			return nil
		case len(args) == 1 && strings.EqualFold(args[0], "r"):
			if err := render(ctx, a, output); err != nil {
				return err
			}
		case len(args) == 1 && strings.EqualFold(args[0], "j"):
			history, err := a.ScheduledAssessmentHistory()
			if err != nil {
				if _, err := fmt.Fprintln(output, "Job history unavailable."); err != nil {
					return err
				}
				continue
			}
			if err := WriteScheduledHistory(output, history); err != nil {
				return err
			}
		case len(args) == 2 && strings.EqualFold(args[0], "d"):
			result, err := a.DiscoverHost(ctx, args[1], transport)
			if err != nil {
				if _, err := fmt.Fprintf(output, "Discovery failed: %v\n", err); err != nil {
					return err
				}
				continue
			}
			encoder := json.NewEncoder(output)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(result); err != nil {
				return err
			}
		default:
			if _, err := fmt.Fprintln(output, "Choose r, d ID, j, or q."); err != nil {
				return err
			}
		}
	}
}

func render(ctx context.Context, a app.App, output io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	config, err := a.Config()
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	state, err := a.State()
	if err != nil {
		return fmt.Errorf("read state: %w", err)
	}
	inventory, err := a.Inventory()
	if err != nil {
		return fmt.Errorf("read inventory: %w", err)
	}
	if _, err := fmt.Fprintf(output, "ServerUpdateOps\nLocal state initialized: %s\n", state.CreatedAt.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if !config.CompactView {
		if _, err := fmt.Fprintf(output, "Configuration schema: %d\nState schema: %d\n", config.SchemaVersion, state.SchemaVersion); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(output, "Registered hosts: %d\n", len(inventory.Hosts)); err != nil {
		return err
	}
	for _, host := range inventory.Hosts {
		route := host.Destination
		if host.Bastion != "" {
			route += " via " + host.Bastion
		}
		if _, err := fmt.Fprintf(output, "  %s  %s\n", host.ID, route); err != nil {
			return err
		}
	}
	return nil
}
