package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/mfuryto/serverupdateops/internal/local"
)

type ImportResult struct {
	SchemaVersion int    `json:"schema_version"`
	Applied       bool   `json:"applied"`
	Additions     []Host `json:"additions"`
	Unchanged     int    `json:"unchanged"`
}

func (a App) ImportInventory(source io.Reader, apply bool) (ImportResult, error) {
	data, err := io.ReadAll(io.LimitReader(source, local.MaxSize+1))
	if err != nil {
		return ImportResult{}, errors.New("could not read inventory input")
	}
	incoming, err := decodeInventory(data, false)
	if err != nil {
		return ImportResult{}, err
	}
	if !apply {
		current, err := a.inventorySnapshot()
		if err != nil {
			return ImportResult{}, err
		}
		_, result, err := mergeInventory(current, incoming)
		return result, err
	}
	var result ImportResult
	err = a.ConfigDir.WithLock(true, func(tx local.Tx) error {
		current, err := readInventory(tx)
		if err != nil {
			return err
		}
		merged, plan, err := mergeInventory(current, incoming)
		if err != nil {
			return err
		}
		if len(plan.Additions) > 0 {
			if err := write(tx, inventoryFile, merged); err != nil {
				return err
			}
		}
		result = plan
		result.Applied = true
		return nil
	})
	return result, err
}

func mergeInventory(current, incoming inventoryStore) (inventoryStore, ImportResult, error) {
	result := ImportResult{SchemaVersion: SchemaVersion, Additions: []Host{}}
	for _, host := range incoming.Hosts {
		if _, retired := slices.BinarySearch(current.RetiredIDs, host.ID); retired {
			return inventoryStore{}, ImportResult{}, fmt.Errorf("%w: %s", ErrHostRetired, host.ID)
		}
		index, found := slices.BinarySearchFunc(current.Hosts, host.ID, compareHostID)
		if found {
			existing := current.Hosts[index]
			if existing.Destination != host.Destination || existing.Bastion != host.Bastion ||
				existing.Environment != host.Environment || !slices.Equal(existing.Groups, host.Groups) ||
				!slices.Equal(existing.Tags, host.Tags) {
				return inventoryStore{}, ImportResult{}, fmt.Errorf("conflicting inventory host ID %s", host.ID)
			}
			result.Unchanged++
		} else {
			result.Additions = append(result.Additions, host)
		}
	}
	current.Hosts = append(current.Hosts, result.Additions...)
	slices.SortFunc(current.Hosts, func(a, b Host) int { return compareHostID(a, b.ID) })
	data, err := json.MarshalIndent(current, "", "  ")
	if err != nil || len(data)+1 > local.MaxSize {
		return inventoryStore{}, ImportResult{}, errors.New("merged inventory exceeds its size limit")
	}
	return current, result, nil
}
