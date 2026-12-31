package alerts

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// deliveryTarget is one place that receives one message for an alert.
type deliveryTarget struct {
	key  string // "user:<id>:email" or "dest:<id>:<channel>"
	user pgtype.UUID
}

func destinationTarget(id pgtype.UUID, channel string, user pgtype.UUID) deliveryTarget {
	return deliveryTarget{key: "dest:" + id.String() + ":" + channel, user: user}
}

func (t deliveryTarget) recipientID() string {
	if !t.user.Valid {
		return ""
	}
	return t.user.String()
}

// deliveryTargetsTx lists where an alert is delivered: for each recipient the
// account email and every active destination that person registered (Discord,
// verified WhatsApp, extra emails, browsers) and, when the alert is for the
// whole organization, the shared destinations of the organization and of the
// project, once each. Every target is its own job with its own 10/h limit (TASKS 2.6, CTO
// #101, #102). The dispatcher checks the destination status and the person's
// subscription again at send time.
func deliveryTargetsTx(ctx context.Context, qtx *sqlcgen.Queries, orgID, projectID pgtype.UUID, recipients []recipient, wholeOrg bool) ([]deliveryTarget, error) {
	var out []deliveryTarget
	seen := make(map[pgtype.UUID]bool)
	add := func(id pgtype.UUID, channel string, user pgtype.UUID) {
		if !seen[id] {
			seen[id] = true
			out = append(out, destinationTarget(id, channel, user))
		}
	}
	for _, r := range recipients {
		out = append(out, deliveryTarget{key: "user:" + r.ID.String() + ":email", user: r.ID})
		dests, err := qtx.ListActiveDestinationsForUser(ctx, sqlcgen.ListActiveDestinationsForUserParams{
			OrganizationID: orgID,
			OwnerUserID:    r.ID,
		})
		if err != nil {
			return nil, fmt.Errorf("list recipient destinations: %w", err)
		}
		for _, d := range dests {
			add(d.ID, d.Channel, r.ID)
		}
	}
	if wholeOrg {
		shared, err := qtx.ListActiveSharedDestinations(ctx, sqlcgen.ListActiveSharedDestinationsParams{OrganizationID: orgID, ProjectID: projectID})
		if err != nil {
			return nil, fmt.Errorf("list shared destinations: %w", err)
		}
		for _, d := range shared {
			add(d.ID, d.Channel, d.OwnerUserID)
		}
	}
	return out, nil
}

// hourlyLimitReachedTx reports whether a destination already had its messages
// for the last hour.
func hourlyLimitReachedTx(ctx context.Context, qtx *sqlcgen.Queries, orgID pgtype.UUID, key string, now time.Time) (bool, error) {
	n, err := qtx.CountQueuedDispatchesForDestinationSince(ctx, sqlcgen.CountQueuedDispatchesForDestinationSinceParams{
		OrganizationID: orgID,
		DestinationKey: key,
		Since:          pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true},
	})
	if err != nil {
		return false, fmt.Errorf("count destination hourly dispatches: %w", err)
	}
	return n >= MaxNotificationsPerDestinationPerHour, nil
}
