// Package monitors runs uptime checks against customer URLs (README §7.3).
//
// The worker process schedules (ScheduleWorker) and the fetcher process, the
// only one with a way out to the internet, checks (CheckWorker), always
// through internal/platform/ssrf (ADR-012).
//
// All checks leave from one server. "Down" therefore means "not reachable from
// Vigia's server", not "down for everybody".
package monitors
