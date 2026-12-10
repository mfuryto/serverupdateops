package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const inventoryFile = "inventory.json"

var (
	ErrHostExists  = errors.New("host ID is already registered")
	ErrNoHost      = errors.New("host ID is not registered")
	ErrInvalidHost = errors.New("invalid inventory host")
	ErrHostEdited  = errors.New("inventory entry changed; refresh before making changes")
	ErrHostRollout = errors.New("resolve the host's rollout before changing its identity or SSH route, or removing it")
	ErrHostProject = errors.New("use a new host ID to move a registered Compose project to a different SSH destination")
)

type Host struct {
	ID           string   `json:"id"`
	Bastion      string   `json:"bastion,omitempty"`
	Destination  string   `json:"destination"`
	HostKey      string   `json:"host_key,omitempty"`
	Environment  string   `json:"environment,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Registration string   `json:"registration,omitempty"`
}

type Inventory struct {
	SchemaVersion int    `json:"schema_version"`
	Hosts         []Host `json:"hosts"`
}

type inventoryStore struct {
	Inventory
	RetiredIDs []string `json:"retired_ids,omitempty"`
}

func (h Host) validate() error {
	if !target.ValidLabel(h.ID) {
		return errors.New("invalid host ID")
	}
	if h.Registration != "" && !planDigestPattern.MatchString(h.Registration) {
		return errors.New("invalid host registration")
	}
	if err := target.ValidateDestination(h.Destination); err != nil {
		return err
	}
	if h.HostKey != "" {
		if err := rolloutwire.ValidateHostKey(h.HostKey); err != nil {
			return err
		}
	}
	if h.Bastion != "" {
		_, destination := target.SplitDestination(h.Destination)
		_, bastion := target.SplitDestination(h.Bastion)
		if target.ValidateDestination(h.Bastion) != nil || strings.EqualFold(destination, bastion) {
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

// UpdateHost changes a host only if it still matches the entry the operator opened.
func (a App) UpdateHost(before, after Host) error {
	if err := after.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidHost, err)
	}
	return a.changeHost(before, &after)
}

// DeleteHost removes the reviewed inventory entry and retires its registration.
func (a App) DeleteHost(before Host) error {
	return a.changeHost(before, nil)
}

func (a App) changeHost(before Host, after *Host) error {
	retire := after == nil || before.ID != after.ID
	update := func() error {
		err := a.ConfigDir.WithLock(false, func(tx local.Tx) error {
			inventory, err := readInventory(tx)
			if err != nil {
				return err
			}
			index, found := slices.BinarySearchFunc(inventory.Hosts, before.ID, compareHostID)
			if !found {
				return ErrNoHost
			}
			if !sameHost(inventory.Hosts[index], before) {
				return ErrHostEdited
			}
			if after != nil && !retire {
				_, oldTarget := target.SplitDestination(before.Destination)
				_, newTarget := target.SplitDestination(after.Destination)
				if oldTarget != newTarget {
					projects, err := readComposeProjects(tx)
					if err != nil {
						return err
					}
					for _, project := range projects.Projects {
						if project.HostID == before.ID && project.HostRegistration == before.Registration {
							return ErrHostProject
						}
					}
				}
				updated := *after
				updated.Registration = before.Registration
				inventory.Hosts[index] = updated
			} else {
				inventory.Hosts = slices.Delete(inventory.Hosts, index, index+1)
				if after != nil {
					if err := inventory.insertHost(*after); err != nil {
						return err
					}
				}
				// Plans and other saved records can still refer to the old ID.
				index, _ := slices.BinarySearch(inventory.RetiredIDs, before.ID)
				inventory.RetiredIDs = slices.Insert(inventory.RetiredIDs, index, before.ID)
			}
			return write(tx, inventoryFile, inventory)
		})
		if errors.Is(err, local.ErrStoreAbsent) {
			return ErrNoHost
		}
		return err
	}
	if !retire && before.Destination == after.Destination && before.Bastion == after.Bastion {
		return update()
	}
	// Preserve the recorded route throughout dispatch and reconciliation.
	return a.rolloutController().TryLock(true, func(local.Tx) error {
		return a.composeController().TryLock(true, func(local.Tx) error {
			if err := a.ensureRouteCanChange(before.ID); err != nil {
				return err
			}
			return update()
		})
	})
}

func sameHost(a, b Host) bool {
	return a.ID == b.ID && a.Destination == b.Destination && a.Bastion == b.Bastion &&
		a.HostKey == b.HostKey && a.Registration == b.Registration &&
		a.Environment == b.Environment && slices.Equal(a.Groups, b.Groups) && slices.Equal(a.Tags, b.Tags)
}

func (a App) ensureRouteCanChange(id string) error {
	return a.StateDir.WithLock(true, func(tx local.Tx) error {
		apt, err := loadRollouts(tx)
		if err != nil {
			return err
		}
		for _, job := range apt {
			for _, step := range job.Hosts {
				if step.Host == id && (step.State == "dispatching" || step.State == "unknown") {
					return ErrHostRollout
				}
			}
		}
		compose, err := readComposeRollouts(tx)
		if err != nil {
			return err
		}
		for _, job := range compose.Entries {
			if job.Target.HostID == id && unresolvedComposeState(job.State) {
				return ErrHostRollout
			}
		}
		docker, err := readDockerUpdates(tx)
		if err != nil {
			return err
		}
		for _, update := range docker {
			if update.Plan.Target.HostID == id && unresolvedDockerUpdate(update.State) {
				return ErrHostRollout
			}
		}
		return nil
	})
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
		if err := inventory.insertHost(host); err != nil {
			return err
		}
		return write(tx, inventoryFile, inventory)
	})
}

func (inventory *inventoryStore) insertHost(host Host) error {
	index, found := slices.BinarySearchFunc(inventory.Hosts, host.ID, compareHostID)
	if found {
		return ErrHostExists
	}
	host.Registration = ""
	if retiredIndex, retired := slices.BinarySearch(inventory.RetiredIDs, host.ID); retired {
		var token [32]byte
		rand.Read(token[:])
		host.Registration = hex.EncodeToString(token[:])
		inventory.RetiredIDs = slices.Delete(inventory.RetiredIDs, retiredIndex, retiredIndex+1)
	}
	inventory.Hosts = slices.Insert(inventory.Hosts, index, host)
	return nil
}

func (a App) Inventory() (Inventory, error) {
	inventory, err := a.inventorySnapshot()
	return inventory.Inventory, err
}

func (a App) inventorySnapshot() (inventoryStore, error) {
	var inventory inventoryStore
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

func emptyInventory() inventoryStore {
	return inventoryStore{Inventory: Inventory{SchemaVersion: SchemaVersion, Hosts: []Host{}}}
}

func readInventory(tx local.Tx) (inventoryStore, error) {
	data, err := tx.Read(inventoryFile)
	if errors.Is(err, os.ErrNotExist) {
		return emptyInventory(), nil
	}
	if err != nil {
		return inventoryStore{}, err
	}
	return decodeInventory(data, true)
}

func decodeInventory(data []byte, stored bool) (inventoryStore, error) {
	fields, version, err := decodeObject(data)
	if err != nil {
		return inventoryStore{}, err
	}
	if version != SchemaVersion {
		return inventoryStore{}, ErrVersion
	}
	inventory := emptyInventory()
	if _, present := fields["retired_ids"]; present {
		if !stored || !field(fields, "retired_ids", &inventory.RetiredIDs) || inventory.RetiredIDs == nil {
			return inventoryStore{}, ErrCorrupt
		}
		delete(fields, "retired_ids")
	}
	var entries []json.RawMessage
	if len(fields) != 2 || !field(fields, "hosts", &entries) || entries == nil {
		return inventoryStore{}, ErrCorrupt
	}
	for _, entry := range entries {
		host, err := decodeHost(entry)
		if err != nil {
			return inventoryStore{}, err
		}
		if !stored {
			host.Registration = ""
		}
		if stored && len(inventory.Hosts) != 0 && inventory.Hosts[len(inventory.Hosts)-1].ID >= host.ID {
			return inventoryStore{}, ErrCorrupt
		}
		inventory.Hosts = append(inventory.Hosts, host)
	}
	for index, id := range inventory.RetiredIDs {
		_, active := slices.BinarySearchFunc(inventory.Hosts, id, compareHostID)
		if !target.ValidLabel(id) || active || (index > 0 && inventory.RetiredIDs[index-1] >= id) {
			return inventoryStore{}, ErrCorrupt
		}
	}
	if !stored {
		slices.SortFunc(inventory.Hosts, func(a, b Host) int { return compareHostID(a, b.ID) })
		for i := 1; i < len(inventory.Hosts); i++ {
			if inventory.Hosts[i-1].ID == inventory.Hosts[i].ID {
				return inventoryStore{}, ErrHostExists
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
		case "host_key":
			dst = &host.HostKey
		case "bastion":
			dst = &host.Bastion
		case "environment":
			dst = &host.Environment
		case "groups":
			dst = &host.Groups
		case "tags":
			dst = &host.Tags
		case "registration":
			dst = &host.Registration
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
