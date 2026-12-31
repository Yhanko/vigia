package notifications

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// auditDestinationTx records a change to a notification destination: who gets
// the alerts of an organization is sensitive. Addresses, URLs and secrets stay
// out of the log. Without a user in actor, the change came from the chat of
// somebody who may have no account.
func auditDestinationTx(ctx context.Context, tx pgx.Tx, tid database.TenantID, actor organizations.Actor, action, destID string, changes map[string]any) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	orgUUID, err := parseUUID(tid.String())
	if err != nil {
		return err
	}
	actorUUID, noUser := parseUUID(actor.UserID)
	actorType := "user"
	if noUser != nil {
		actorType = "system"
	}
	if changes == nil {
		changes = map[string]any{}
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	requestID := actor.RequestID
	if requestID == "" {
		requestID = "req_internal"
	}
	return sqlcgen.New(tx).InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID:             pgtype.UUID{Bytes: id, Valid: true},
		OrganizationID: orgUUID,
		ActorType:      actorType,
		ActorID:        actorUUID,
		Action:         action,
		ResourceType:   "notification_destination",
		ResourceID:     &destID,
		Result:         "success",
		IpPrefix:       actor.IPPrefix,
		UserAgent:      actor.UserAgent,
		RequestID:      requestID,
		Changes:        raw,
	})
}
