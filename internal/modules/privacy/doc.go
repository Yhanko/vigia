// Package privacy implements the data-subject workflows and the end of life of
// customer data (README §17.2, ADR-009 §3.5, critical-flows.md §4):
//
//   - export of everything an organization owns, as encrypted JSON lines;
//   - erasure of one person's events in a project;
//   - definitive purge of projects and organizations after the grace period;
//   - removal of stored objects whose database row is gone.
package privacy
