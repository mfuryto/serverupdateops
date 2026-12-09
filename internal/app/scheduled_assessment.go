package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const scheduledHistoryFile = "scheduled-assessments.json"
const scheduledRetention = 30 * 24 * time.Hour
const scheduledHistoryLimit = 256

var ErrScheduleOverlap = errors.New("a scheduled assessment is already running")
var ErrScheduledAssessment = errors.New("scheduled configuration assessment did not complete")

type ScheduledAssessment struct {
	Sequence   uint64               `json:"sequence"`
	HostID     string               `json:"host_id"`
	Profile    string               `json:"profile"`
	State      string               `json:"state"`
	StartedAt  time.Time            `json:"started_at"`
	FinishedAt *time.Time           `json:"finished_at,omitempty"`
	Counts     *ConfigurationCounts `json:"counts,omitempty"`
}

type ConfigurationCounts struct {
	Passed       int `json:"passed"`
	Failed       int `json:"failed"`
	Inconclusive int `json:"inconclusive"`
}

type ScheduledAssessmentHistory struct {
	SchemaVersion int                   `json:"schema_version"`
	LastSequence  uint64                `json:"last_sequence"`
	Jobs          []ScheduledAssessment `json:"jobs"`
}

type ScheduledAssessmentRun struct {
	Schedule ScheduleDecision     `json:"schedule"`
	Job      *ScheduledAssessment `json:"job,omitempty"`
}

func (a App) RunScheduledAssessment(ctx context.Context, schedule MaintenanceSchedule, id, profile string, observer ConfigurationInspector) (ScheduledAssessmentRun, error) {
	var run ScheduledAssessmentRun
	if profile != LinuxBaselineProfile {
		return run, ErrConfigurationProfile
	}
	if !target.ValidLabel(id) {
		return run, ErrNoHost
	}
	lock := local.Store(filepath.Join(string(a.StateDir), "scheduled-assessment-controller"))
	err := lock.TryLock(true, func(local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		host, err := a.Host(id)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		run.Schedule, err = schedule.Evaluate(now)
		if err != nil || !run.Schedule.Allowed {
			return err
		}
		job := ScheduledAssessment{HostID: host.ID, Profile: profile, State: "running", StartedAt: now}
		if err := a.updateScheduledHistory(func(history *ScheduledAssessmentHistory) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			now = time.Now().UTC()
			run.Schedule, err = schedule.Evaluate(now)
			if err != nil || !run.Schedule.Allowed {
				return err
			}
			job.StartedAt = now
			if history.LastSequence == math.MaxUint64 {
				return ErrCorrupt
			}
			for i := range history.Jobs {
				previous := &history.Jobs[i]
				if previous.State == "running" {
					previous.State = "interrupted"
					finished := now
					if finished.Before(previous.StartedAt) {
						finished = previous.StartedAt
					}
					previous.FinishedAt = &finished
				}
			}
			history.Jobs = retainScheduledJobs(history.Jobs, now)
			if len(history.Jobs) >= scheduledHistoryLimit {
				history.Jobs = history.Jobs[len(history.Jobs)-scheduledHistoryLimit+1:]
			}
			history.LastSequence++
			job.Sequence = history.LastSequence
			history.Jobs = append(history.Jobs, job)
			return nil
		}); err != nil {
			return err
		}

		if !run.Schedule.Allowed {
			return nil
		}
		result, assessmentErr := assessLinuxConfiguration(ctx, host, observer)
		finished := time.Now().UTC()
		if finished.Before(now) {
			finished = now
		}
		job.FinishedAt = &finished
		if assessmentErr == nil {
			job.State = "completed"
			counts := ConfigurationCounts{}
			for _, check := range result.Checks {
				switch check.Result {
				case "pass":
					counts.Passed++
				case "fail":
					counts.Failed++
				default:
					counts.Inconclusive++
				}
			}
			job.Counts = &counts
		} else {
			job.State = "failed"
		}
		if err := a.updateScheduledHistory(func(history *ScheduledAssessmentHistory) error {
			if len(history.Jobs) == 0 || history.Jobs[len(history.Jobs)-1].Sequence != job.Sequence {
				return ErrCorrupt
			}
			history.Jobs[len(history.Jobs)-1] = job
			return nil
		}); err != nil {
			return err
		}
		run.Job = &job
		if assessmentErr != nil {
			return ErrScheduledAssessment
		}
		return nil
	})
	if errors.Is(err, local.ErrLocked) {
		err = ErrScheduleOverlap
	}
	return run, err
}

func (a App) ScheduledAssessmentHistory() (ScheduledAssessmentHistory, error) {
	var history ScheduledAssessmentHistory
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		history, err = readScheduledHistory(tx)
		return err
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		return emptyScheduledHistory(), nil
	}
	history.Jobs = retainScheduledJobs(history.Jobs, time.Now().UTC())
	return history, err
}

func retainScheduledJobs(jobs []ScheduledAssessment, now time.Time) []ScheduledAssessment {
	cutoff := now.Add(-scheduledRetention)
	return slices.DeleteFunc(jobs, func(job ScheduledAssessment) bool {
		return job.FinishedAt != nil && job.FinishedAt.Before(cutoff)
	})
}

func emptyScheduledHistory() ScheduledAssessmentHistory {
	return ScheduledAssessmentHistory{SchemaVersion: 1, Jobs: []ScheduledAssessment{}}
}

func (a App) updateScheduledHistory(update func(*ScheduledAssessmentHistory) error) error {
	return a.StateDir.WithLock(true, func(tx local.Tx) error {
		history, err := readScheduledHistory(tx)
		if err != nil {
			return err
		}
		if err := update(&history); err != nil {
			return err
		}
		raw, err := json.Marshal(history)
		if err != nil {
			return err
		}
		return tx.ReplaceLimit(scheduledHistoryFile, raw, local.MaxSnapshotSize)
	})
}

func readScheduledHistory(tx local.Tx) (ScheduledAssessmentHistory, error) {
	raw, err := tx.ReadLimit(scheduledHistoryFile, local.MaxSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return emptyScheduledHistory(), nil
	}
	if err != nil {
		return ScheduledAssessmentHistory{}, err
	}
	var history ScheduledAssessmentHistory
	if json.Unmarshal(raw, &history) != nil || history.Jobs == nil || len(history.Jobs) > scheduledHistoryLimit {
		return ScheduledAssessmentHistory{}, ErrCorrupt
	}
	if history.SchemaVersion != 1 {
		return ScheduledAssessmentHistory{}, ErrVersion
	}
	canonical, err := json.Marshal(history)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ScheduledAssessmentHistory{}, ErrCorrupt
	}
	var previous uint64
	for i, job := range history.Jobs {
		if job.Sequence <= previous || job.Sequence > history.LastSequence || !validScheduledJob(job) ||
			(job.State == "running" && (i != len(history.Jobs)-1 || job.Sequence != history.LastSequence)) {
			return ScheduledAssessmentHistory{}, ErrCorrupt
		}
		previous = job.Sequence
	}
	return history, nil
}

func validScheduledJob(job ScheduledAssessment) bool {
	if !target.ValidLabel(job.HostID) || job.Profile != LinuxBaselineProfile || job.StartedAt.IsZero() {
		return false
	}
	if job.State == "running" {
		return job.Counts == nil && job.FinishedAt == nil
	}
	if job.FinishedAt == nil || job.FinishedAt.Before(job.StartedAt) {
		return false
	}
	switch job.State {
	case "failed", "interrupted":
		return job.Counts == nil
	case "completed":
		counts := job.Counts
		n := len(linuxBaselineKeys)
		return counts != nil && counts.Passed >= 0 && counts.Failed >= 0 && counts.Inconclusive >= 0 &&
			counts.Passed <= n && counts.Failed <= n && counts.Inconclusive <= n && counts.Passed+counts.Failed+counts.Inconclusive == n
	default:
		return false
	}
}
