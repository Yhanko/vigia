// Package oncall escalates incidents that nobody acknowledged and knows who is
// on call (ADR-044). The escalation starts in incidents.Open; the Engine here
// moves it, and Service holds the policy and the shifts.
package oncall

import (
	"errors"
	"time"
)

// Limits of ADR-044 §3.1 and §3.2.
const (
	MaxLevels       = 10
	MaxTargets      = 10
	MaxRepeats      = 5
	MaxWaitMinutes  = 1440
	MaxParticipants = 50
	maxSchedules    = 50
	maxOverrides    = 100 // of one schedule, not finished yet
	maxOverrideTime = 90 * 24 * time.Hour
)

// Target types.
const (
	TargetUser        = "user"
	TargetSchedule    = "schedule"
	TargetDestination = "destination"
)

// Rotations.
const (
	RotationDaily  = "daily"
	RotationWeekly = "weekly"
)

// Errors that the handler translates.
var (
	ErrInvalidInput = errors.New("oncall: invalid input")
	ErrNotFound     = errors.New("oncall: not found")
	ErrNameTaken    = errors.New("oncall: a schedule with that name exists")
	ErrInUse        = errors.New("oncall: the escalation policy uses the schedule")
)

// Policy is the escalation policy of an organization.
type Policy struct {
	Enabled     bool    `json:"enabled"`
	MinSeverity string  `json:"min_severity"`
	RepeatCount int     `json:"repeat_count"`
	Levels      []Level `json:"levels"`
}

// Level tells its targets and waits for somebody to acknowledge the incident.
type Level struct {
	WaitMinutes int      `json:"wait_minutes"`
	Targets     []Target `json:"targets"`
}

// Target is a person, a schedule or a shared destination.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ScheduleInput is what a schedule is made of.
type ScheduleInput struct {
	Name         string   `json:"name"`
	Timezone     string   `json:"timezone"`
	Rotation     string   `json:"rotation"`
	HandoverTime string   `json:"handover_time"` // HH:MM, local
	StartDate    string   `json:"start_date"`    // YYYY-MM-DD, local
	Participants []string `json:"participants"`  // user IDs, in order
}

// Schedule is a rotation, with who is on call now.
type Schedule struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Timezone     string     `json:"timezone"`
	Rotation     string     `json:"rotation"`
	HandoverTime string     `json:"handover_time"`
	StartDate    string     `json:"start_date"`
	Participants []string   `json:"participants"`
	Overrides    []Override `json:"overrides"`
	OnCallUserID string     `json:"on_call_user_id,omitempty"` // absent when nobody is
	NextHandover time.Time  `json:"next_handover_at"`
}

// OverrideInput replaces who is on call for a time.
type OverrideInput struct {
	UserID   string    `json:"user_id"`
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
}

// Override is a stored OverrideInput.
type Override struct {
	ID       string    `json:"id"`
	UserID   string    `json:"user_id"`
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
}
