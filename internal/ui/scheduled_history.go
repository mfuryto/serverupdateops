package ui

import (
	"fmt"
	"io"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
)

func WriteScheduledHistory(output io.Writer, history app.ScheduledAssessmentHistory) error {
	if len(history.Jobs) == 0 {
		_, err := fmt.Fprintln(output, "No scheduled assessments in local history.")
		return err
	}
	for _, job := range history.Jobs {
		counts := ""
		if job.Counts != nil {
			counts = fmt.Sprintf("  passed %d, failed %d, inconclusive %d", job.Counts.Passed, job.Counts.Failed, job.Counts.Inconclusive)
		}
		if _, err := fmt.Fprintf(output, "%d  %s  %s  %s  %s%s\n", job.Sequence, job.StartedAt.UTC().Format(time.RFC3339), job.HostID, job.Profile, job.State, counts); err != nil {
			return err
		}
	}
	return nil
}
