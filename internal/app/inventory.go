package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const inventoryFile = "inventory.json"

var (
	ErrHostExists  = errors.New("host ID is already registered")
	ErrNoHost      = errors.New("host ID is not registered")
	ErrInvalidHost = errors.New("invalid inventory host")
)

type Host struct {
	ID          string   `json:"id"`
	Bastion     string   `json:"bastion,omitempty"`
	Destination string   `json:"destination"`
	Environment string   `json:"environment,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

type Inventory struct {
	SchemaVersion int    `json:"schema_version"`
	Hosts         []Host `json:"hosts"`
}

func (h Host) validate() error {
	if !target.ValidLabel(h.ID) {
		return errors.New("invalid host ID")
	}
	if err := target.ValidateDestination(h.Destination); err != nil {
		return err
	}
	if h.Bastion != "" {
		if target.ValidateDestination(h.Bastion) != nil || strings.EqualFold(h.Destination, h.Bastion) {
			return errors.New("invalid bastion destination")
		}
	}
	if h.Environment != "" && !target.ValidLabel(h.Environment) {
		return errors.New("invalid environment")
	}
	for _, labels := range [][]string{h.Groups, h.Tags} {
		seen := make(map[string]bool, len(labels))
		for _, label := range labels {
			if !target.ValidLabel(label) || seen[label] {
				return errors.New("invalid or duplicate group or tag")
			}
			seen[label] = true
		}
	}
	return nil
}

func (a App) AddHost(host Host) error {
	if err := host.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidHost, err)
	}
	return a.ConfigDir.WithLock(true, func(tx local.Tx) error {
		inventory, err := readInventory(tx)
		if err != nil {
			return err
		}
		index, found := slices.BinarySearchFunc(inventory.Hosts, host.ID, compareHostID)
		if found {
			return ErrHostExists
		}
		inventory.Hosts = slices.Insert(inventory.Hosts, index, host)
		return write(tx, inventoryFile, inventory)
	})
}

func (a App) Inventory() (Inventory, error) {
	var inventory Inventory
	err := a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		var err error
		inventory, err = readInventory(tx)
		return err
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		return emptyInventory(), nil
	}
	return inventory, err
}

func (a App) Host(id string) (Host, error) {
	if !target.ValidLabel(id) {
		return Host{}, errors.New("invalid host ID")
	}
	inventory, err := a.Inventory()
	if err != nil {
		return Host{}, err
	}
	index, found := slices.BinarySearchFunc(inventory.Hosts, id, compareHostID)
	if !found {
		return Host{}, ErrNoHost
	}
	return inventory.Hosts[index], nil
}

func compareHostID(host Host, id string) int {
	return strings.Compare(host.ID, id)
}

func emptyInventory() Inventory {
	return Inventory{SchemaVersion: SchemaVersion, Hosts: []Host{}}
}

func readInventory(tx local.Tx) (Inventory, error) {
	data, err := tx.Read(inventoryFile)
	if errors.Is(err, os.ErrNotExist) {
		return emptyInventory(), nil
	}
	if err != nil {
		return Inventory{}, err
	}
	return decodeInventory(data, true)
}

func decodeInventory(data []byte, stored bool) (Inventory, error) {
	fields, version, err := decodeObject(data)
	if err != nil {
		return Inventory{}, err
	}
	if version != SchemaVersion {
		return Inventory{}, ErrVersion
	}
	var entries []json.RawMessage
	if len(fields) != 2 || !field(fields, "hosts", &entries) || entries == nil {
		return Inventory{}, ErrCorrupt
	}
	inventory := emptyInventory()
	for _, entry := range entries {
		host, err := decodeHost(entry)
		if err != nil {
			return Inventory{}, err
		}
		if stored && len(inventory.Hosts) != 0 && inventory.Hosts[len(inventory.Hosts)-1].ID >= host.ID {
			return Inventory{}, ErrCorrupt
		}
		inventory.Hosts = append(inventory.Hosts, host)
	}
	if !stored {
		slices.SortFunc(inventory.Hosts, func(a, b Host) int { return compareHostID(a, b.ID) })
		for i := 1; i < len(inventory.Hosts); i++ {
			if inventory.Hosts[i-1].ID == inventory.Hosts[i].ID {
				return Inventory{}, ErrHostExists
			}
		}
	}
	return inventory, nil
}

func decodeHost(data []byte) (Host, error) {
	fields, err := objectFields(data)
	if err != nil {
		return Host{}, err
	}
	host := Host{}
	for key, value := range fields {
		var dst any
		switch key {
		case "id":
			dst = &host.ID
		case "destination":
			dst = &host.Destination
		case "bastion":
			dst = &host.Bastion
		case "environment":
			dst = &host.Environment
		case "groups":
			dst = &host.Groups
		case "tags":
			dst = &host.Tags
		default:
			return Host{}, ErrCorrupt
		}
		if string(value) == "null" || json.Unmarshal(value, dst) != nil {
			return Host{}, ErrCorrupt
		}
	}
	if err := host.validate(); err != nil {
		return Host{}, ErrCorrupt
	}
	return host, nil
}
