package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/local"
)

type fleetEvidence struct {
	HostID        string     `json:"host_id"`
	Checked       *time.Time `json:"checked_at,omitempty"`
	Distribution  string     `json:"distribution,omitempty"`
	Version       string     `json:"version,omitempty"`
	Architecture  string     `json:"architecture,omitempty"`
	Fixes         *int       `json:"fixes,omitempty"`
	Findings      *int       `json:"findings,omitempty"`
	PackageCount  *int       `json:"package_count,omitempty"`
	Metadata      *time.Time `json:"metadata_at,omitempty"`
	Advisories    *time.Time `json:"advisories_at,omitempty"`
	Coverage      string     `json:"coverage,omitempty"`
	Reboot        *bool      `json:"reboot_marker,omitempty"`
	Images        *int       `json:"image_updates,omitempty"`
	ImagesAt      *time.Time `json:"images_at,omitempty"`
	ImagesPartial bool       `json:"images_partial,omitempty"`
}

type fleetRecord struct {
	Schema   int            `json:"schema_version"`
	Target   app.PlanTarget `json:"target"`
	HostKey  string         `json:"host_key,omitempty"`
	Evidence fleetEvidence  `json:"evidence"`
}

type fleetSchedule struct {
	Schema  int       `json:"schema_version"`
	Minutes int       `json:"minutes"`
	Last    time.Time `json:"last_started_at"`
}

func (d *dashboard) fleetStore() local.Store {
	return local.Store(filepath.Join(string(d.app.StateDir), "fleet"))
}

func readFleetRecord(tx local.Tx, host app.Host) (fleetRecord, error) {
	initial := fleetRecord{Schema: 1, Target: host.PlanTarget(), HostKey: host.HostKey, Evidence: fleetEvidence{HostID: host.ID}}
	raw, err := tx.Read("host-" + host.ID + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return initial, nil
	}
	var record fleetRecord
	if err != nil {
		return initial, err
	}
	if json.Unmarshal(raw, &record) != nil || record.Schema != 1 {
		return initial, errors.New("invalid fleet evidence")
	}
	if record.Target != initial.Target || record.HostKey != initial.HostKey || record.Evidence.HostID != host.ID {
		return initial, nil
	}
	return record, nil
}

func (d *dashboard) updateFleet(host app.Host, update func(*fleetEvidence)) error {
	current, err := d.app.Host(host.ID)
	if err != nil || current.PlanTarget() != host.PlanTarget() || current.HostKey != host.HostKey {
		return app.ErrHostEdited
	}
	return d.fleetStore().WithLock(true, func(tx local.Tx) error {
		record, err := readFleetRecord(tx, host)
		if err != nil {
			return err
		}
		update(&record.Evidence)
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return tx.Replace("host-"+host.ID+".json", raw)
	})
}

func readFleetSchedule(tx local.Tx) (fleetSchedule, error) {
	settings := fleetSchedule{Schema: 1}
	raw, err := tx.Read("schedule.json")
	if errors.Is(err, os.ErrNotExist) {
		return settings, nil
	}
	if err != nil {
		return settings, err
	}
	if json.Unmarshal(raw, &settings) != nil || settings.Schema != 1 || !validFleetInterval(settings.Minutes) {
		return fleetSchedule{}, errors.New("invalid fleet schedule")
	}
	return settings, nil
}

func validFleetInterval(minutes int) bool {
	return minutes == 0 || minutes == 60 || minutes == 360 || minutes == 1440
}

func writeFleetSchedule(tx local.Tx, schedule fleetSchedule) error {
	data, err := json.Marshal(schedule)
	if err != nil {
		return err
	}
	return tx.Replace("schedule.json", data)
}

func (d *dashboard) fleet(w http.ResponseWriter) {
	inventory, err := d.app.Inventory()
	if err != nil {
		http.Error(w, "Fleet inventory is unavailable.", http.StatusInternalServerError)
		return
	}
	result := struct {
		Hosts    []fleetEvidence `json:"hosts"`
		Schedule fleetSchedule   `json:"schedule"`
	}{Hosts: []fleetEvidence{}, Schedule: fleetSchedule{Schema: 1}}
	err = d.fleetStore().WithLock(false, func(tx local.Tx) error {
		result.Schedule, err = readFleetSchedule(tx)
		if err != nil {
			return err
		}
		for _, host := range inventory.Hosts {
			record, err := readFleetRecord(tx, host)
			if err != nil {
				return err
			}
			result.Hosts = append(result.Hosts, record.Evidence)
		}
		return nil
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		for _, host := range inventory.Hosts {
			result.Hosts = append(result.Hosts, fleetEvidence{HostID: host.ID})
		}
	} else if err != nil {
		http.Error(w, "Saved fleet evidence could not be read.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, result)
}

func (d *dashboard) setFleetSchedule(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Minutes int `json:"minutes"`
	}
	if !readJSON(w, r, 1024, &input) {
		return
	}
	if !validFleetInterval(input.Minutes) {
		http.Error(w, "Choose Off, one hour, six hours or one day.", http.StatusBadRequest)
		return
	}
	settings := fleetSchedule{Schema: 1, Minutes: input.Minutes, Last: time.Now().UTC()}
	if err := d.fleetStore().WithLock(true, func(tx local.Tx) error {
		return writeFleetSchedule(tx, settings)
	}); err != nil {
		http.Error(w, "The scheduled check could not be saved.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, settings)
}

func (d *dashboard) runFleetScheduler(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			d.runScheduledFleetCheck(ctx, now.UTC())
		}
	}
}

func (d *dashboard) runScheduledFleetCheck(ctx context.Context, now time.Time) {
	if ctx.Err() != nil || len(d.running) != 0 {
		return
	}
	admitted := false
	err := d.fleetStore().WithLock(false, func(tx local.Tx) error {
		settings, err := readFleetSchedule(tx)
		if err != nil || settings.Minutes == 0 || now.Before(settings.Last.Add(time.Duration(settings.Minutes)*time.Minute)) {
			return err
		}
		settings.Last = now
		if err := writeFleetSchedule(tx, settings); err != nil {
			return err
		}
		admitted = true
		return nil
	})
	if err != nil || !admitted {
		return
	}
	inventory, err := d.app.Inventory()
	if err != nil {
		return
	}
	for _, host := range inventory.Hosts {
		if ctx.Err() != nil {
			return
		}
		// Yield between hosts so a maintenance job can take precedence.
		select {
		case d.running <- struct{}{}:
		default:
			return
		}
		if d.clientUpdate != nil && d.clientUpdate.Status().State == "installing" {
			<-d.running
			return
		}
		check, cancel := context.WithTimeout(ctx, assessmentTimeout)
		d.assessment(check, host.ID)
		cancel()
		<-d.running
	}
}
