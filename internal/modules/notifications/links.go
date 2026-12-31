package notifications

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// This file links accounts and rooms of a chat (ADR-045 §3.5): the person asks
// from the chat, and reads the answer there.

const (
	linkCodeTTL = 10 * time.Minute // business-defaults.md §2
	// maxListedLinks bounds the answer about what is linked.
	maxListedLinks = 10

	// PurposePerson and PurposeRoom are what a code links.
	PurposePerson = "person"
	PurposeRoom   = "room"

	audienceUser         = "user"
	audienceOrganization = "organization"

	statusActive   = "active"
	statusPending  = "pending_verification"
	statusDisabled = "disabled"

	reasonRefused = "refused"

	actionAccept = "i:a:"
	actionRefuse = "i:r:"
)

// What people read in the chat.
const (
	replyTryAgain     = "Não foi possível concluir agora. Tenta de novo dentro de instantes."
	replyTooMany      = "Demasiados pedidos seguidos. Tenta de novo daqui a um minuto."
	replyBadCode      = "Este código não é válido, já foi usado ou expirou. Cria outro no Vigia, em Notificações."
	replyNotAllowed   = "Quem criou este código já não tem permissão para o usar. Cria outro no Vigia."
	replyNeedsRoom    = "Este código liga um canal. Escreve o comando no canal do servidor que vai receber os alertas."
	replyNotManager   = "Só quem tem a permissão Gerir servidor pode fazer isto num canal. Para a tua conta, escreve o comando numa conversa privada com o bot."
	replyNotWritable  = "O bot não consegue escrever neste canal. Dá-lhe as permissões Ver canal e Enviar mensagens e tenta de novo."
	replyLimit        = "A organização já tem todos os destinos de alertas que o plano permite."
	replyPersonLinked = "Conta ligada. Passas a receber aqui os alertas de %s."
	replyRoomLinked   = "Canal ligado. Os alertas de %s passam a chegar aqui."
	replyNothing      = "Não há nada ligado ao Vigia aqui."
	replyStopped      = "Feito. O Vigia não envia mais alertas para aqui."
	replyInviteGone   = "Este convite já não existe."
	replyInviteOther  = "Este convite não é para ti."
	replyAccepted     = "Aceitaste. Passas a receber aqui os alertas de %s. Para parar, escreve /vigia parar."
	replyRefused      = "Recusaste. Esta organização não te pode convidar de novo."
)

// errLink is an answer that is not a failure of ours: nothing was changed.
type errLink string

func (e errLink) Error() string { return string(e) }

// replyTo does what the person asked. An error means that nothing was changed
// and that trying again may help.
func (h *InboundHTTPHandler) replyTo(ctx context.Context, ev port.InboundEvent) (port.InboundReply, error) {
	if h.cipher == nil || h.authz == nil || len(h.addressPepper) == 0 {
		return port.InboundReply{}, errors.New("notifications: links are not configured")
	}
	var (
		reply port.InboundReply
		err   error
	)
	switch ev.Type {
	case port.EventLinkAccount:
		reply.Text, err = h.link(ctx, ev)
	case port.EventOptOut:
		reply.Text, err = h.stop(ctx, ev)
	case port.EventStatus:
		reply.Text, err = h.status(ctx, ev)
	case port.EventAction:
		reply, err = h.answerInvitation(ctx, ev)
	default:
		err = fmt.Errorf("notifications: no answer for %q", ev.Type)
	}
	var refused errLink
	if errors.As(err, &refused) {
		return port.InboundReply{Text: string(refused)}, nil
	}
	if errors.Is(err, ErrTargetLimit) {
		return port.InboundReply{Text: replyLimit}, nil
	}
	return reply, err
}

func (h *InboundHTTPHandler) link(ctx context.Context, ev port.InboundEvent) (string, error) {
	sum := sha256.Sum256([]byte(ev.Token))
	tok, err := h.q.LookupLinkToken(ctx, sqlcgen.LookupLinkTokenParams{Channel: string(ev.Channel), TokenHash: sum[:]})
	if err != nil {
		return "", noRowsAs(err, errLink(replyBadCode))
	}
	tid, err := database.ParseTenantID(tok.OrganizationID.String())
	if err != nil {
		return "", err
	}
	dest := linkedDestination{
		org: tok.OrganizationID, owner: tok.UserID, channel: ev.Channel, address: ev.Address,
		audience: audienceUser, name: chatName(ev.ChatTitle), status: statusActive,
	}
	perm, text := organizations.PermProjectRead, replyPersonLinked
	if tok.Purpose == PurposeRoom {
		switch {
		case ev.Room == nil:
			return "", errLink(replyNeedsRoom)
		case !ev.Room.Managed:
			return "", errLink(replyNotManager)
		case !ev.Room.Writable:
			return "", errLink(replyNotWritable)
		}
		perm, text = organizations.PermProjectUpdate, replyRoomLinked
		dest.audience, dest.address, dest.name, dest.project = audienceOrganization, ev.Room.Address, chatName(ev.Room.Title), tok.ProjectID
	}
	// Whoever created the code may have left, or lost the permission, since.
	actor := organizations.Actor{UserID: tok.UserID.String()}
	if _, err := h.authz.Authorize(ctx, tid, actor, perm); err != nil {
		if errors.Is(err, organizations.ErrNotFound) || errors.Is(err, organizations.ErrForbidden) || errors.Is(err, organizations.ErrMFASetupRequired) {
			return "", errLink(replyNotAllowed)
		}
		return "", err
	}

	now := h.clk.Now().UTC()
	var what string
	err = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		used, err := qtx.ConsumeLinkToken(ctx, sqlcgen.ConsumeLinkTokenParams{
			OrganizationID: tok.OrganizationID, ID: tok.TokenID, UsedAt: timestamptz(now),
		})
		if err != nil {
			return err
		}
		if used == 0 {
			return errLink(replyBadCode)
		}
		hmacs := h.addressHMACs(ev.Channel, dest.address)
		found, err := qtx.LockLinkedDestination(ctx, sqlcgen.LockLinkedDestinationParams{
			OrganizationID: tok.OrganizationID, Channel: string(ev.Channel), AddressHmacs: hmacs, ProjectID: dest.project,
		})
		if err != nil {
			return err
		}
		dest.id = newPgUUID()
		if len(found) > 0 {
			dest.id = found[0].ID
		}
		if len(found) == 0 || found[0].Status != statusActive {
			if err := h.roomForOneMoreTx(ctx, tx, tok.OrganizationID, dest.id); err != nil {
				return err
			}
		}
		if err := dest.saveTx(ctx, qtx, h.cipher, h.addressPepper, now); err != nil {
			return err
		}
		if tok.Purpose == PurposePerson {
			// They ask for it now, so an old refusal no longer holds.
			if err := qtx.ForgetRefusal(ctx, sqlcgen.ForgetRefusalParams{
				OrganizationID: tok.OrganizationID, Channel: string(ev.Channel), AddressHmacs: hmacs,
			}); err != nil {
				return err
			}
		}
		d, err := qtx.DescribeLinkedDestination(ctx, sqlcgen.DescribeLinkedDestinationParams{OrganizationID: tok.OrganizationID, ID: dest.id})
		if err != nil {
			return err
		}
		what = describe(d)
		return auditDestinationTx(ctx, tx, tid, actor, "notification_destination.linked", dest.id.String(),
			map[string]any{"channel": string(ev.Channel), "purpose": tok.Purpose})
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(text, what), nil
}

// roomForOneMoreTx checks the limit of the plan for a destination that is about
// to become active. Its own pending row must not count against it.
func (h *InboundHTTPHandler) roomForOneMoreTx(ctx context.Context, tx pgx.Tx, org, id pgtype.UUID) error {
	if err := h.q.WithTx(tx).SetInvitationState(ctx, sqlcgen.SetInvitationStateParams{
		OrganizationID: org, ID: id, Status: statusDisabled, Now: timestamptz(h.clk.Now().UTC()),
	}); err != nil {
		return err
	}
	return checkTargetLimit(ctx, h.targets, tx, org)
}

func (h *InboundHTTPHandler) stop(ctx context.Context, ev port.InboundEvent) (string, error) {
	address, err := ownAddress(ev)
	if err != nil {
		return "", err
	}
	found, err := h.disableAddress(ctx, ev.Channel, address, "opt_out")
	if err != nil {
		return "", err
	}
	if found == 0 {
		return replyNothing, nil
	}
	return replyStopped, nil
}

func (h *InboundHTTPHandler) status(ctx context.Context, ev port.InboundEvent) (string, error) {
	address, err := ownAddress(ev)
	if err != nil {
		return "", err
	}
	matches, err := h.lookupAddress(ctx, ev.Channel, address)
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return replyNothing, nil
	}
	var b strings.Builder
	b.WriteString("Alertas do Vigia ligados aqui:\n")
	for i, m := range matches {
		if i == maxListedLinks {
			fmt.Fprintf(&b, "e mais %d", len(matches)-i)
			break
		}
		tid, err := database.ParseTenantID(m.OrganizationID.String())
		if err != nil {
			return "", err
		}
		err = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			d, err := h.q.WithTx(tx).DescribeLinkedDestination(ctx, sqlcgen.DescribeLinkedDestinationParams{OrganizationID: m.OrganizationID, ID: m.DestinationID})
			if err != nil {
				return err
			}
			state := map[string]string{statusActive: "ligado", statusPending: "à espera da tua resposta"}[d.Status]
			if state == "" {
				state = "parado"
			}
			fmt.Fprintf(&b, "- %s: %s\n", describe(d), state)
			return nil
		})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) { // removed meanwhile
			return "", err
		}
	}
	return b.String(), nil
}

// ownAddress is the place an event is about. A room belongs to whoever manages it.
func ownAddress(ev port.InboundEvent) (string, error) {
	if ev.Room == nil {
		return ev.Address, nil
	}
	if !ev.Room.Managed {
		return "", errLink(replyNotManager)
	}
	return ev.Room.Address, nil
}

// invitationAction builds the ID of a button. The answer comes back signed by
// the provider, and is checked against the row of the invitation.
func invitationAction(action string, org, dest pgtype.UUID) string {
	return action + hex.EncodeToString(org.Bytes[:]) + ":" + hex.EncodeToString(dest.Bytes[:])
}

func parseInvitationAction(raw string) (action string, org, dest pgtype.UUID, ok bool) {
	if len(raw) != len(actionAccept)+65 || raw[len(actionAccept)+32] != ':' {
		return "", org, dest, false
	}
	action = raw[:len(actionAccept)]
	n, err := hex.Decode(org.Bytes[:], []byte(raw[len(action):len(action)+32]))
	m, err2 := hex.Decode(dest.Bytes[:], []byte(raw[len(action)+33:]))
	org.Valid, dest.Valid = true, true
	return action, org, dest, err == nil && err2 == nil && n == 16 && m == 16 && (action == actionAccept || action == actionRefuse)
}

func (h *InboundHTTPHandler) answerInvitation(ctx context.Context, ev port.InboundEvent) (port.InboundReply, error) {
	gone := port.InboundReply{Text: replyInviteGone, Closes: true}
	action, org, id, ok := parseInvitationAction(ev.Token)
	if !ok {
		return gone, nil
	}
	tid, err := database.ParseTenantID(org.String())
	if err != nil {
		return gone, nil //nolint:nilerr // not an organization
	}
	now := h.clk.Now().UTC()
	reply := gone
	err = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		inv, err := qtx.GetInvitedDestinationForUpdate(ctx, sqlcgen.GetInvitedDestinationForUpdateParams{OrganizationID: org, ID: id, Channel: string(ev.Channel)})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(h.addressHMACs(ev.Channel, ev.Address), func(sum []byte) bool { return hmac.Equal(sum, inv.AddressHmac) }) {
			return errLink(replyInviteOther)
		}
		if inv.Status != statusPending {
			return nil // already answered, or stopped
		}
		event := "notification_destination.accepted"
		if action == actionRefuse {
			event = "notification_destination.refused"
			reason := reasonRefused
			if err := qtx.SaveRefusal(ctx, sqlcgen.SaveRefusalParams{
				OrganizationID: org, Channel: string(ev.Channel), AddressHmac: inv.AddressHmac, CreatedAt: timestamptz(now),
			}); err != nil {
				return err
			}
			if err := qtx.SetInvitationState(ctx, sqlcgen.SetInvitationStateParams{
				OrganizationID: org, ID: id, Status: statusDisabled, Reason: &reason, Now: timestamptz(now),
			}); err != nil {
				return err
			}
			reply.Text = replyRefused
		} else {
			if inv.Audience == audienceUser {
				if _, err := qtx.GetActiveVerifiedMember(ctx, sqlcgen.GetActiveVerifiedMemberParams{OrganizationID: org, UserID: inv.OwnerUserID}); err != nil {
					return noRowsAs(err, errLink(replyInviteGone))
				}
			}
			if err := h.roomForOneMoreTx(ctx, tx, org, id); err != nil {
				return err
			}
			if err := qtx.SetInvitationState(ctx, sqlcgen.SetInvitationStateParams{
				OrganizationID: org, ID: id, Status: statusActive, Now: timestamptz(now),
			}); err != nil {
				return err
			}
			d, err := qtx.DescribeLinkedDestination(ctx, sqlcgen.DescribeLinkedDestinationParams{OrganizationID: org, ID: id})
			if err != nil {
				return err
			}
			reply.Text = fmt.Sprintf(replyAccepted, describe(d))
		}
		return auditDestinationTx(ctx, tx, tid, organizations.Actor{}, event, id.String(), map[string]any{"channel": string(ev.Channel)})
	})
	return reply, err
}

func describe(d sqlcgen.DescribeLinkedDestinationRow) string {
	if d.ProjectName != "" {
		return TruncateText(d.OrganizationName, 60) + " (projecto " + TruncateText(d.ProjectName, 60) + ")"
	}
	return TruncateText(d.OrganizationName, 60)
}

// chatName cleans a name that anybody may have chosen.
func chatName(raw string) string {
	name := TruncateText(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, raw), 60)
	if name == "" || name == "#" {
		return "Discord"
	}
	return name
}

// linkedDestination is a person or a room of a chat, ready to be stored.
type linkedDestination struct {
	id, org, owner, project pgtype.UUID
	channel                 port.Channel
	address, name           string
	audience, status        string
	invitedAt               pgtype.Timestamptz
}

func (d linkedDestination) saveTx(ctx context.Context, qtx *sqlcgen.Queries, cipher SecretCipher, pepper []byte, now time.Time) error {
	plain, err := json.Marshal(map[string]string{"address": d.address})
	if err != nil {
		return err
	}
	sealed, err := cipher.Encrypt(destinationScope(d.org, d.id), plain)
	if err != nil {
		return fmt.Errorf("encrypt destination: %w", err)
	}
	return qtx.SaveLinkedDestination(ctx, sqlcgen.SaveLinkedDestinationParams{
		ID: d.id, OrganizationID: d.org, OwnerUserID: d.owner, Channel: string(d.channel), Name: d.name,
		ConfigEncrypted: sealed, AddressHmac: ComputeAddressHMAC(pepper, d.channel, d.address),
		Audience: d.audience, ProjectID: d.project, InvitedAt: d.invitedAt, Status: d.status, Now: timestamptz(now),
	})
}

// destinationScope is where the configuration of a destination is encrypted.
func destinationScope(org, id pgtype.UUID) crypto.Scope {
	return crypto.Scope{
		OwnerType: crypto.OwnerTypeOrg, OwnerID: org.String(),
		Table: "notification_destinations", Column: "config_encrypted", RecordID: id.String(),
	}
}

func timestamptz(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

// newLinkCode stores a single-use code and returns it. Only its hash is kept.
func newLinkCode(ctx context.Context, pool *pgxpool.Pool, tid database.TenantID, user, project pgtype.UUID, channel port.Channel, purpose string, now time.Time) (code string, expiresAt time.Time, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	org, err := parseUUID(tid.String())
	if err != nil {
		return "", time.Time{}, err
	}
	code = base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(code))
	expiresAt = now.Add(linkCodeTTL)
	err = database.WithTenantTx(ctx, pool, tid, func(tx pgx.Tx) error {
		return sqlcgen.New(tx).CreateLinkToken(ctx, sqlcgen.CreateLinkTokenParams{
			ID: newPgUUID(), OrganizationID: org, UserID: user, ProjectID: project, Channel: string(channel), Purpose: purpose,
			TokenHash: sum[:], ExpiresAt: timestamptz(expiresAt), CreatedAt: timestamptz(now),
		})
	})
	return code, expiresAt, err
}
