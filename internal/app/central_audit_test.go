package app

import (
	"strings"
	"testing"
	"time"
)

func TestCentralAuditRetentionPreservesSequence(t *testing.T) {
	now := time.Now().UTC()
	job := centralJob{ID: strings.Repeat("a", 64), Assessment: centralAssessment{HostID: "fixture", Profile: LinuxBaselineProfile}}
	journal := centralJournal{SchemaVersion: 1, Records: []centralRecord{{Actor: "fixture-actor", Job: job}}}
	if err := journal.recordEvent("fixture-actor", job, "submitted", 0, now.Add(-centralAuditRetention-time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < centralAuditLimit+1; i++ {
		if err := journal.recordEvent("fixture-worker", job, "claimed", 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(journal.Audit) != centralAuditLimit || journal.AuditSequence != centralAuditLimit+2 ||
		journal.Audit[0].Sequence != 3 || !validCentralAudit(journal) {
		t.Fatalf("retention lost event order or the sequence watermark")
	}
}
