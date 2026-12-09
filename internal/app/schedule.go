package app

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
)

var ErrSchedulePolicy = errors.New("invalid maintenance schedule policy")

type MaintenanceSchedule struct {
	location  *time.Location
	windows   []maintenanceWindow
	blackouts []maintenanceBlackout
	expires   time.Time
}

type maintenanceWindow struct {
	day        time.Weekday
	start, end int
}

type maintenanceBlackout struct {
	start, end time.Time
}

type ScheduleDecision struct {
	SchemaVersion int       `json:"schema_version"`
	TimeZone      string    `json:"time_zone"`
	At            time.Time `json:"at"`
	LocalTime     time.Time `json:"local_time"`
	Allowed       bool      `json:"allowed"`
	Reason        string    `json:"reason"`
}

func ReadMaintenanceSchedule(input io.Reader) (MaintenanceSchedule, error) {
	data, err := io.ReadAll(io.LimitReader(input, local.MaxSize+1))
	if err != nil {
		return MaintenanceSchedule{}, err
	}
	if len(data) > local.MaxSize {
		return MaintenanceSchedule{}, ErrSchedulePolicy
	}
	fields, version, err := decodeObject(data)
	if err != nil {
		return MaintenanceSchedule{}, ErrSchedulePolicy
	}
	if version != 1 {
		return MaintenanceSchedule{}, ErrVersion
	}
	for key := range fields {
		switch key {
		case "schema_version", "time_zone", "windows", "blackouts", "expires_at":
		default:
			return MaintenanceSchedule{}, ErrSchedulePolicy
		}
	}
	var zone string
	var windows, blackouts []json.RawMessage
	if !field(fields, "time_zone", &zone) || len(zone) > 128 || (zone != "UTC" && !strings.Contains(zone, "/")) ||
		!field(fields, "windows", &windows) || len(windows) == 0 || len(windows) > 128 {
		return MaintenanceSchedule{}, ErrSchedulePolicy
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return MaintenanceSchedule{}, ErrSchedulePolicy
	}
	result := MaintenanceSchedule{location: location}
	if _, ok := fields["expires_at"]; ok && (!field(fields, "expires_at", &result.expires) || result.expires.IsZero()) {
		return MaintenanceSchedule{}, ErrSchedulePolicy
	}
	if _, ok := fields["blackouts"]; ok && (!field(fields, "blackouts", &blackouts) || blackouts == nil || len(blackouts) > 128) {
		return MaintenanceSchedule{}, ErrSchedulePolicy
	}
	for _, raw := range windows {
		window, ok := parseMaintenanceWindow(raw)
		if !ok {
			return MaintenanceSchedule{}, ErrSchedulePolicy
		}
		result.windows = append(result.windows, window)
	}
	for _, raw := range blackouts {
		fields, err := objectFields(raw)
		var entry maintenanceBlackout
		if err != nil || len(fields) != 2 || !field(fields, "start", &entry.start) || !field(fields, "end", &entry.end) ||
			entry.start.IsZero() || !entry.end.After(entry.start) {
			return MaintenanceSchedule{}, ErrSchedulePolicy
		}
		result.blackouts = append(result.blackouts, entry)
	}
	return result, nil
}

func parseMaintenanceWindow(raw json.RawMessage) (maintenanceWindow, bool) {
	fields, err := objectFields(raw)
	var day, start, end string
	if err != nil || len(fields) != 3 || !field(fields, "day", &day) || !field(fields, "start", &start) || !field(fields, "end", &end) {
		return maintenanceWindow{}, false
	}
	from, ok := wallMinute(start)
	until, validEnd := wallMinute(end)
	if !ok || !validEnd || from == until {
		return maintenanceWindow{}, false
	}
	for d := time.Sunday; d <= time.Saturday; d++ {
		if day == strings.ToLower(d.String()) {
			return maintenanceWindow{d, from, until}, true
		}
	}
	return maintenanceWindow{}, false
}

func wallMinute(value string) (int, bool) {
	if len(value) != len("15:04") {
		return 0, false
	}
	parsed, err := time.Parse("15:04", value)
	return parsed.Hour()*60 + parsed.Minute(), err == nil
}

func (schedule MaintenanceSchedule) Evaluate(at time.Time) (ScheduleDecision, error) {
	if schedule.location == nil || at.IsZero() {
		return ScheduleDecision{}, ErrSchedulePolicy
	}
	localTime := at.In(schedule.location)
	result := ScheduleDecision{SchemaVersion: 1, TimeZone: schedule.location.String(), At: at.UTC(), LocalTime: localTime, Reason: "outside_window"}
	if !schedule.expires.IsZero() && !at.Before(schedule.expires) {
		result.Reason = "expired"
		return result, nil
	}
	for _, entry := range schedule.blackouts {
		if !at.Before(entry.start) && at.Before(entry.end) {
			result.Reason = "blackout"
			return result, nil
		}
	}
	day, minute := localTime.Weekday(), localTime.Hour()*60+localTime.Minute()
	for _, window := range schedule.windows {
		if window.contains(day, minute) {
			result.Allowed, result.Reason = true, "within_window"
			break
		}
	}
	return result, nil
}

func (window maintenanceWindow) contains(day time.Weekday, minute int) bool {
	if window.start < window.end {
		return day == window.day && minute >= window.start && minute < window.end
	}
	return (day == window.day && minute >= window.start) ||
		(day == (window.day+1)%7 && minute < window.end)
}
