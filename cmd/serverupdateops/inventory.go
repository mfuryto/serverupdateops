package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func runInventory(ctx context.Context, args []string, output, diagnostics io.Writer, ssh discovery.SSH) int {
	var host app.Host
	var action string
	if len(args) != 0 {
		action = args[0]
	}
	switch action {
	case "add":
		flags := flag.NewFlagSet("inventory add", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		env := flags.String("environment", "", "environment label")
		groups := flags.String("groups", "", "comma-separated group labels")
		tags := flags.String("tags", "", "comma-separated tag labels")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 2 {
			return invalidCommand(diagnostics)
		}
		host = app.Host{ID: flags.Arg(0), Destination: flags.Arg(1), Environment: *env}
		if *groups != "" {
			host.Groups = strings.Split(*groups, ",")
		}
		if *tags != "" {
			host.Tags = strings.Split(*tags, ",")
		}
	case "list":
		if len(args) != 1 {
			return invalidCommand(diagnostics)
		}
	case "discover":
		if len(args) != 2 {
			return invalidCommand(diagnostics)
		}
	default:
		return invalidCommand(diagnostics)
	}

	a, err := app.FromEnvironment()
	if err == nil {
		switch action {
		case "add":
			err = a.AddHost(host)
		case "list":
			var inventory app.Inventory
			inventory, err = a.Inventory()
			if err == nil {
				err = json.NewEncoder(output).Encode(inventory)
			}
		case "discover":
			err = discoverHost(ctx, a, args[1], output, ssh)
		}
	}
	if err != nil {
		return report(diagnostics, "inventory "+action, err)
	}
	return 0
}

func discoverHost(ctx context.Context, a app.App, id string, output io.Writer, ssh discovery.SSH) error {
	host, err := a.Host(id)
	if err != nil {
		return err
	}
	facts, err := ssh.Discover(ctx, host.Destination)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(struct {
		SchemaVersion int             `json:"schema_version"`
		HostID        string          `json:"host_id"`
		Source        string          `json:"source"`
		ObservedAt    time.Time       `json:"observed_at"`
		Facts         discovery.Facts `json:"facts"`
	}{SchemaVersion: 1, HostID: host.ID, Source: "ssh", ObservedAt: time.Now().UTC(), Facts: facts})
}
