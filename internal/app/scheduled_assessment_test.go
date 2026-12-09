package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

func TestScheduledAssessmentOverlapAndRecovery(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	if err := a.AddHost(Host{ID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}); err != nil {
		t.Fatal(err)
	}
	policy := MaintenanceSchedule{location: time.UTC, windows: []maintenanceWindow{}}
	for day := time.Sunday; day <= time.Saturday; day++ {
		policy.windows = append(policy.windows, maintenanceWindow{day, 0, 720}, maintenanceWindow{day, 720, 0})
	}
	now := time.Now().UTC()
	blocked := policy
	blocked.blackouts = []maintenanceBlackout{{now.Add(-time.Hour), now.Add(time.Hour)}}
	forbidden := configurationObserver(func(context.Context, string, string) (discovery.LinuxBaseline, error) {
		t.Error("blocked job reached probe")
		return discovery.LinuxBaseline{}, nil
	})
	run, err := a.RunScheduledAssessment(t.Context(), blocked, "fixture", LinuxBaselineProfile, forbidden)
	if err != nil || run.Schedule.Reason != "blackout" || run.Job != nil {
		t.Fatalf("%+v %v", run, err)
	}

	old := now.Add(-31 * 24 * time.Hour)
	if err := a.updateScheduledHistory(func(history *ScheduledAssessmentHistory) error {
		history.LastSequence = 2
		history.Jobs = []ScheduledAssessment{
			{Sequence: 1, HostID: "fixture", Profile: LinuxBaselineProfile, State: "failed", StartedAt: old, FinishedAt: &old},
			{Sequence: 2, HostID: "fixture", Profile: LinuxBaselineProfile, State: "running", StartedAt: now},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		probe := configurationObserver(func(_ context.Context, destination, bastion string) (discovery.LinuxBaseline, error) {
			if destination != "fixture-target" || bastion != "fixture-jump" {
				t.Error("wrong route")
			}
			close(entered)
			<-release
			return discovery.LinuxBaseline{ProtectedHardlinks: "1", ProtectedSymlinks: "0", DmesgRestrict: "missing"}, nil
		})
		_, err := a.RunScheduledAssessment(t.Context(), policy, "fixture", LinuxBaselineProfile, probe)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("job did not start: %v", err)
	}
	_, err = a.RunScheduledAssessment(t.Context(), policy, "fixture", LinuxBaselineProfile, forbidden)
	close(release)
	if !errors.Is(err, ErrScheduleOverlap) {
		t.Fatalf("expected overlap denial, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	probeFailure := configurationObserver(func(context.Context, string, string) (discovery.LinuxBaseline, error) {
		return discovery.LinuxBaseline{}, errors.New("private transport detail")
	})
	failed, err := a.RunScheduledAssessment(t.Context(), policy, "fixture", LinuxBaselineProfile, probeFailure)
	if !errors.Is(err, ErrScheduledAssessment) || failed.Job == nil || failed.Job.State != "failed" {
		t.Fatalf("%+v %v", failed, err)
	}
	history, err := a.ScheduledAssessmentHistory()
	if err != nil || len(history.Jobs) != 3 || history.LastSequence != 4 || history.Jobs[0].State != "interrupted" ||
		history.Jobs[0].Sequence != 2 || history.Jobs[1].State != "completed" || history.Jobs[1].Counts == nil ||
		*history.Jobs[1].Counts != (ConfigurationCounts{1, 1, 1}) || history.Jobs[2].State != "failed" {
		t.Fatalf("history %+v (%v)", history, err)
	}
}
