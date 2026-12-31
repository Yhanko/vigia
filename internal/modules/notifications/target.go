package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

var (
	// errNoRecipient: the person or destination is gone or not active.
	errNoRecipient = errors.New("notifications: no active recipient")
	// errDestinationConfig: the destination exists but cannot be used.
	errDestinationConfig = errors.New("notifications: unusable destination configuration")
)

// destinationRef is a parsed AlertNotificationArgs.DestinationKey.
type destinationRef struct {
	user        pgtype.UUID // account email of this person, or
	destination pgtype.UUID // a stored destination
	// channel as written in the key. For a stored destination it is only a
	// label for metrics and history until its row is read.
	channel port.Channel
}

// parseDestinationKey accepts "user:<id>", "user:<id>:email" and
// "dest:<id>:<channel>". Anything else is an error.
func parseDestinationKey(key string) (destinationRef, error) {
	parts := strings.Split(key, ":")
	invalid := fmt.Errorf("notifications: unknown destination key %q", key)
	if len(parts) < 2 {
		return destinationRef{}, invalid
	}
	id, err := parseUUID(parts[1])
	if err != nil {
		return destinationRef{}, invalid
	}
	switch {
	case parts[0] == "user" && (len(parts) == 2 || len(parts) == 3 && parts[2] == string(port.ChannelEmail)):
		return destinationRef{user: id, channel: port.ChannelEmail}, nil
	case parts[0] == "dest" && len(parts) == 3 && knownChannel(port.Channel(parts[2])):
		return destinationRef{destination: id, channel: port.Channel(parts[2])}, nil
	default:
		return destinationRef{}, invalid
	}
}

func knownChannel(c port.Channel) bool {
	switch c {
	case port.ChannelEmail, port.ChannelDiscord, port.ChannelWhatsApp, port.ChannelWebhook,
		port.ChannelWebPush, port.ChannelSlack, port.ChannelTeams:
		return true
	default:
		return false
	}
}

// isIntegration tells the channels that always belong to the organization.
func isIntegration(c port.Channel) bool {
	return c == port.ChannelWebhook || c == port.ChannelSlack || c == port.ChannelTeams
}

type resolvedTarget struct {
	target     port.Destination
	id         pgtype.UUID // stored destination, if any
	ownerEmail string
}

// resolveTargetTx turns a reference into a deliverable destination. It returns
// errNoRecipient, errDestinationConfig, or a database error worth retrying.
func (d *Dispatcher) resolveTargetTx(ctx context.Context, qtx *sqlcgen.Queries, orgID pgtype.UUID, ref destinationRef) (resolvedTarget, error) {
	if ref.user.Valid {
		u, err := qtx.GetActiveVerifiedMember(ctx, sqlcgen.GetActiveVerifiedMemberParams{OrganizationID: orgID, UserID: ref.user})
		if err != nil {
			return resolvedTarget{}, noRowsAs(err, errNoRecipient)
		}
		return resolvedTarget{
			target:     port.Destination{Channel: port.ChannelEmail, Address: u.Email, Label: maskEmail(u.Email)},
			ownerEmail: u.Email,
		}, nil
	}

	row, err := qtx.GetNotificationDestinationByID(ctx, sqlcgen.GetNotificationDestinationByIDParams{
		OrganizationID: orgID,
		ID:             ref.destination,
	})
	if err != nil {
		return resolvedTarget{}, noRowsAs(err, errNoRecipient)
	}
	out := resolvedTarget{
		id: row.ID,
		target: port.Destination{
			Channel:       port.Channel(row.Channel),
			DestinationID: row.ID.String(),
			Label:         row.Name,
		},
	}
	if row.VerifiedSender != nil {
		out.target.VerifiedSender = *row.VerifiedSender
	}
	if row.Status != "active" {
		return out, errNoRecipient
	}
	personal := row.Audience == audienceUser && !isIntegration(port.Channel(row.Channel))
	if row.OwnerUserID.Valid {
		u, err := qtx.GetActiveVerifiedMember(ctx, sqlcgen.GetActiveVerifiedMemberParams{OrganizationID: orgID, UserID: row.OwnerUserID})
		if errors.Is(err, pgx.ErrNoRows) && personal {
			return out, errNoRecipient // they left after the alert was queued
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return out, err
		}
		out.ownerEmail = u.Email
	}
	if out.target.Address, err = d.decryptAddress(row); err != nil {
		return out, fmt.Errorf("%w: %w", errDestinationConfig, err)
	}
	return out, nil
}

// decryptAddress returns what the adapter of the channel expects in
// port.Destination.Address: the plain address for email, Discord and
// WhatsApp; the whole configuration (JSON) for the channels that need more
// than an address.
func (d *Dispatcher) decryptAddress(row sqlcgen.GetNotificationDestinationByIDRow) (string, error) {
	if d.cipher == nil {
		return "", errors.New("cipher not configured")
	}
	plain, err := d.cipher.Decrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   row.OrganizationID.String(),
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  row.ID.String(),
	}, row.ConfigEncrypted)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	switch port.Channel(row.Channel) {
	case port.ChannelWebhook, port.ChannelWebPush, port.ChannelSlack, port.ChannelTeams:
		return string(plain), nil
	default:
	}
	var cfg struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return "", errors.New("not valid JSON") // the cause could quote the address
	}
	if cfg.Address == "" {
		return "", errors.New("empty address")
	}
	return cfg.Address, nil
}

// breakerKey groups failures by what they share. Email, Discord and WhatsApp
// go through one provider; the other channels go to an endpoint each customer
// chose, and one that is down must not stop the others.
func breakerKey(channel port.Channel, destination pgtype.UUID) string {
	switch channel {
	case port.ChannelEmail, port.ChannelDiscord, port.ChannelWhatsApp:
		return string(channel)
	default:
		return string(channel) + ":" + destination.String()
	}
}

// alertPath is the page of the application an alert links to.
func alertPath(args alerts.AlertNotificationArgs) string {
	switch {
	case args.IncidentID != "":
		return "/organizations/" + args.OrganizationID + "/incidents/" + args.IncidentID
	case args.IssueID != "":
		return "/organizations/" + args.OrganizationID + "/issues/" + args.IssueID
	default:
		return ""
	}
}

func (d *Dispatcher) absoluteURL(path string) string {
	if d.appURL == "" || path == "" {
		return ""
	}
	return d.appURL + path
}

func noRowsAs(err, replacement error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return replacement
	}
	return err
}
