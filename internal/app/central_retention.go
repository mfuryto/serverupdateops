package app

import (
	"slices"
	"time"
)

func centralFinishedAt(job centralJob, now time.Time) *time.Time {
	if now.Before(job.SubmittedAt) {
		now = job.SubmittedAt
	}
	return &now
}

func (journal *centralJournal) pruneJobs(now time.Time) {
	// Older journals had contiguous sequences, with no separate watermark.
	if journal.JobSequence == 0 {
		journal.JobSequence = uint64(len(journal.Records))
	}
	cutoff := now.Add(-centralAuditRetention)
	journal.Audit = slices.DeleteFunc(journal.Audit, func(event centralEvent) bool { return event.At.Before(cutoff) })
	retained := make(map[string]bool, len(journal.Audit))
	for _, event := range journal.Audit {
		retained[event.JobID] = true
	}
	for i := range journal.Records {
		job := &journal.Records[i].Job
		// Retain legacy terminal records for a full interval after this
		// store first observes them with retention support.
		if job.FinishedAt == nil && (job.State == "completed" || job.State == "failed" || job.State == "interrupted") {
			job.FinishedAt = centralFinishedAt(*job, now)
		}
	}
	journal.Records = slices.DeleteFunc(journal.Records, func(entry centralRecord) bool {
		return entry.Job.FinishedAt != nil && entry.Job.FinishedAt.Before(cutoff) && !retained[entry.Job.ID]
	})
}
