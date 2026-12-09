package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func runInventory(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer, ssh app.Discoverer) int {
	var host app.Host
	var importPath string
	var apply bool
	var action string
	if len(args) != 0 {
		action = args[0]
	}
	switch action {
	case "add":
		flags := flag.NewFlagSet("inventory add", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		bastion := flags.String("bastion", "", "OpenSSH bastion alias or IP address")
		env := flags.String("environment", "", "environment label")
		groups := flags.String("groups", "", "comma-separated group labels")
		tags := flags.String("tags", "", "comma-separated tag labels")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 2 {
			return invalidCommand(diagnostics)
		}
		host = app.Host{ID: flags.Arg(0), Destination: flags.Arg(1), Bastion: *bastion, Environment: *env}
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
	case "import":
		flags := flag.NewFlagSet("inventory import", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.BoolVar(&apply, "apply", false, "apply the validated import")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 1 {
			return invalidCommand(diagnostics)
		}
		importPath = flags.Arg(0)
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
			var result app.HostDiscovery
			result, err = a.DiscoverHost(ctx, args[1], ssh)
			if err == nil {
				err = json.NewEncoder(output).Encode(result)
			}
		case "import":
			err = importInventory(a, importPath, apply, input, output)
		}
	}
	if err != nil {
		return report(diagnostics, "inventory "+action, err)
	}
	return 0
}

func importInventory(a app.App, path string, apply bool, input io.Reader, output io.Writer) error {
	if path != "-" {
		file, err := openRegularInput(path, "inventory input")
		if err != nil {
			return err
		}
		defer file.Close()
		input = file
	}
	result, err := a.ImportInventory(input, apply)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

func openRegularInput(path, description string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("could not open " + description)
	}
	file := os.NewFile(uintptr(fd), description)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New(description + " must be a regular file")
	}
	return file, nil
}
