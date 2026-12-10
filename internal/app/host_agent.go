package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"slices"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type AgentEnrollment struct {
	Target    PlanTarget `json:"target"`
	HostKey   string     `json:"host_key"`
	Key       string     `json:"key"`
	Installed bool       `json:"installed,omitempty"`
}

var ErrAgentNotEnrolled = errors.New("install the host agent on this server before starting agent updates")

func (a App) HostAgent(target PlanTarget, key string, create bool) (AgentEnrollment, error) {
	if rolloutwire.ValidateHostKey(key) != nil {
		return AgentEnrollment{}, ErrInvalidHost
	}
	var enrollment AgentEnrollment
	err := a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		inventory, err := readInventory(tx)
		if err != nil {
			return err
		}
		for _, host := range inventory.Hosts {
			if host.ID != target.HostID {
				continue
			}
			if host.PlanTarget() != target {
				return ErrHostEdited
			}
			file := "agent-" + target.StorageKey() + ".json"
			data, err := tx.Read(file)
			if err == nil {
				if agentwire.Decode(data, &enrollment) != nil || !agentwire.Token(enrollment.Key) {
					return ErrCorrupt
				}
				if enrollment.Target != target || enrollment.HostKey != key {
					return ErrHostEdited
				}
				return nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if !create {
				return ErrAgentNotEnrolled
			}
			var secret [32]byte
			rand.Read(secret[:])
			enrollment = AgentEnrollment{Target: target, HostKey: key, Key: hex.EncodeToString(secret[:])}
			return write(tx, file, enrollment)
		}
		return ErrNoHost
	})
	return enrollment, err
}

func (a App) HasHostAgent(target PlanTarget) bool {
	var enrollment AgentEnrollment
	err := a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		inventory, err := readInventory(tx)
		if err != nil {
			return err
		}
		index, found := slices.BinarySearchFunc(inventory.Hosts, target.HostID, compareHostID)
		if !found || inventory.Hosts[index].PlanTarget() != target {
			return ErrHostEdited
		}
		data, err := tx.Read("agent-" + target.StorageKey() + ".json")
		if err != nil {
			return err
		}
		return agentwire.Decode(data, &enrollment)
	})
	return err == nil && enrollment.Target == target && agentwire.Token(enrollment.Key) && enrollment.Installed
}

func (a App) MarkHostAgentInstalled(enrollment AgentEnrollment) error {
	return a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		inventory, err := readInventory(tx)
		if err != nil {
			return err
		}
		index, found := slices.BinarySearchFunc(inventory.Hosts, enrollment.Target.HostID, compareHostID)
		if !found || inventory.Hosts[index].PlanTarget() != enrollment.Target {
			return ErrHostEdited
		}
		file := "agent-" + enrollment.Target.StorageKey() + ".json"
		data, err := tx.Read(file)
		if err != nil {
			return err
		}
		var current AgentEnrollment
		if agentwire.Decode(data, &current) != nil || current != enrollment {
			return ErrHostEdited
		}
		current.Installed = true
		return write(tx, file, current)
	})
}
