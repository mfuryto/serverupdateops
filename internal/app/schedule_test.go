package app

import (
	"strings"
	"testing"
	"time"
)

const scheduleFixture = `{
 "schema_version":1,"time_zone":"Europe/Oslo",
 "windows":[
  {"day":"saturday","start":"23:00","end":"01:00"},
  {"day":"sunday","start":"02:00","end":"03:00"}
 ],
 "blackouts":[{"start":"2026-10-25T00:15:00Z","end":"2026-10-25T00:30:00Z"}],
 "expires_at":"2026-10-25T01:45:00Z"
}`

func TestMaintenanceScheduleCivilTime(t *testing.T) {
	policy, err := ReadMaintenanceSchedule(strings.NewReader(scheduleFixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ at, reason string }{
		{"2026-03-29T00:00:00Z", "outside_window"},
		{"2026-03-29T01:00:00Z", "outside_window"},
		{"2026-10-24T21:00:00Z", "within_window"},
		{"2026-10-24T22:59:59Z", "within_window"},
		{"2026-10-24T23:00:00Z", "outside_window"},
		{"2026-10-25T00:00:00Z", "within_window"},
		{"2026-10-25T00:15:00Z", "blackout"},
		{"2026-10-25T00:30:00Z", "within_window"},
		{"2026-10-25T01:30:00Z", "within_window"},
		{"2026-10-25T01:45:00Z", "expired"},
	} {
		at, err := time.Parse(time.RFC3339, tc.at)
		if err != nil {
			t.Fatal(err)
		}
		result, err := policy.Evaluate(at)
		if err != nil || result.Reason != tc.reason || result.Allowed != (tc.reason == "within_window") {
			t.Errorf("%s: %+v (%v), expected %s", tc.at, result, err, tc.reason)
		}
	}
}

func TestMaintenanceScheduleRejectsBadPolicy(t *testing.T) {
	for _, input := range []string{
		strings.Replace(scheduleFixture, `"Europe/Oslo"`, `"Local"`, 1),
		strings.Replace(scheduleFixture, `"schema_version":1`, `"schema_version":2`, 1),
		strings.Replace(scheduleFixture, `"start":"23:00"`, `"start":"23:00","start":"20:00"`, 1),
		strings.Replace(scheduleFixture, `"end":"01:00"`, `"end":"23:00"`, 1),
		scheduleFixture + "{}",
	} {
		if _, err := ReadMaintenanceSchedule(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted invalid policy: %s", input)
		}
	}
}
