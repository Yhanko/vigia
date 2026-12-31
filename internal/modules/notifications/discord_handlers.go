package notifications

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	// An invitation reaches somebody who did not ask for it (ADR-045 §3.5).
	invitationsPerOrgPerDay    = 20
	invitationsPerPersonPerDay = 3
	linkCodesPerMinute         = 10

	discordUserPrefix = "user:"

	// Why an invitation did not arrive.
	inviteBlocked     = "cannot_message"
	inviteUnavailable = "provider_unavailable"
)

var discordID = regexp.MustCompile(`^[1-9][0-9]{14,19}$`)

// DiscordHandlerConfig wires the endpoints of the Discord screen.
type DiscordHandlerConfig struct {
	Pool       *pgxpool.Pool
	Authorizer Authorizer
	Cipher     SecretCipher
	// Sender is nil when this installation has no bot: the screen says so.
	Sender port.Sender
	// InstallURL is where the manager of a server adds the bot.
	InstallURL     string
	Limiter        ratelimit.Limiter
	Targets        TargetLimiter
	AddressPepper  []byte
	SecondPepper   []byte // while the pepper is being replaced
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// DiscordHandler serves the Discord screen: codes that link an account or a
// channel, and the colleagues somebody adds.
type DiscordHandler struct {
	cfg DiscordHandlerConfig
	q   *sqlcgen.Queries
}

// NewDiscordHandler constructs a DiscordHandler.
func NewDiscordHandler(cfg DiscordHandlerConfig) (*DiscordHandler, error) {
	if cfg.Pool == nil || cfg.Authorizer == nil || cfg.Cipher == nil || len(cfg.AddressPepper) == 0 {
		return nil, errors.New("notifications discord: pool, authorizer, cipher and pepper are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &DiscordHandler{cfg: cfg, q: sqlcgen.New(cfg.Pool)}, nil
}

// Mount registers the endpoints on the authenticated /api/v1 router.
func (h *DiscordHandler) Mount(v1 chi.Router) {
	const base = "/organizations/{orgId}/notifications/discord"
	v1.Get(base, h.overview)
	v1.Post(base+"/link", h.createCode)
	v1.Post(base+"/colleagues", h.addColleague)
	v1.Post(base+"/colleagues/{destinationId}/invite", h.inviteAgain)
	v1.Post(base+"/destinations/{destinationId}/test", h.test)
}

type discordDestination struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // person, channel or colleague
	Name      string    `json:"name"`
	MaskedID  string    `json:"maskedId"`
	Status    string    `json:"status"`
	Reason    *string   `json:"reason,omitempty"`
	ProjectID *string   `json:"projectId,omitempty"`
	UserID    *string   `json:"userId,omitempty"` // the member who gets the alerts
	Mine      bool      `json:"mine"`
	CreatedAt time.Time `json:"createdAt"`
}

type discordOverview struct {
	Available    bool                 `json:"available"`
	InstallURL   string               `json:"installUrl,omitempty"`
	CanManage    bool                 `json:"canManage"`
	Destinations []discordDestination `json:"destinations"`
}

func (h *DiscordHandler) overview(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := authorizeOrg(w, r, h.cfg.Authorizer, h.cfg.TrustedProxies, organizations.PermProjectRead)
	if !ok {
		return
	}
	rows, manager, ok := h.visible(w, r, tid, actor)
	if !ok {
		return
	}
	out := discordOverview{Available: h.cfg.Sender != nil, CanManage: manager, Destinations: []discordDestination{}}
	if out.Available {
		out.InstallURL = h.cfg.InstallURL
	}
	for _, row := range rows {
		address, err := h.address(row.OrganizationID, row.ID, row.ConfigEncrypted)
		if err != nil {
			h.cfg.Logger.ErrorContext(r.Context(), "destination cannot be read", "destination_id", row.ID.String(), "error", err)
		}
		d := discordDestination{
			ID: row.ID.String(), Name: row.Name, MaskedID: maskID(address), Status: row.Status, Reason: row.DisabledReason,
			Mine: row.Audience == audienceUser && row.OwnerUserID.String() == actor.UserID, CreatedAt: row.CreatedAt.Time.UTC(),
		}
		switch {
		case row.Audience == audienceOrganization && !row.InvitedAt.Valid:
			d.Kind = "channel"
		case row.InvitedAt.Valid && !d.Mine:
			d.Kind = "colleague"
		default:
			d.Kind = "person"
		}
		if row.ProjectID.Valid {
			id := row.ProjectID.String()
			d.ProjectID = &id
		}
		if row.Audience == audienceUser && row.OwnerUserID.Valid {
			id := row.OwnerUserID.String()
			d.UserID = &id
		}
		out.Destinations = append(out.Destinations, d)
	}
	httpserver.WriteJSON(w, http.StatusOK, out)
}

// visible lists the Discord destinations the person may handle.
func (h *DiscordHandler) visible(w http.ResponseWriter, r *http.Request, tid database.TenantID, actor organizations.Actor) (rows []sqlcgen.ListUserNotificationDestinationsRow, manager, ok bool) {
	_, err := h.cfg.Authorizer.Authorize(r.Context(), tid, actor, organizations.PermProjectUpdate)
	if err != nil && !errors.Is(err, organizations.ErrForbidden) {
		organizations.WriteAuthorizeError(w, r, err)
		return nil, false, false
	}
	manager = err == nil
	org, user, ok := ids(w, r, tid, actor)
	if !ok {
		return nil, false, false
	}
	err = database.WithTenantTx(r.Context(), h.cfg.Pool, tid, func(tx pgx.Tx) error {
		all, err := h.q.WithTx(tx).ListUserNotificationDestinations(r.Context(), sqlcgen.ListUserNotificationDestinationsParams{
			OrganizationID: org, OwnerUserID: user, Manager: manager,
		})
		for _, row := range all {
			if row.Channel == string(port.ChannelDiscord) {
				rows = append(rows, row)
			}
		}
		return err
	})
	if err != nil {
		h.fail(w, r, "list discord destinations", err)
		return nil, false, false
	}
	return rows, manager, true
}

func (h *DiscordHandler) createCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose   string  `json:"purpose"`
		ProjectID *string `json:"projectId"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	perm, purpose := organizations.PermProjectRead, PurposePerson
	switch {
	case req.Purpose == "channel":
		perm, purpose = organizations.PermProjectUpdate, PurposeRoom
	case req.Purpose != "person" || req.ProjectID != nil:
		invalidRequest(w, r, "purpose must be person, or channel with an optional projectId.")
		return
	}
	actor, tid, ok := authorizeOrg(w, r, h.cfg.Authorizer, h.cfg.TrustedProxies, perm)
	if !ok || !h.configured(w, r) || !h.allow(w, r, "code:"+actor.UserID, linkCodesPerMinute, time.Minute) {
		return
	}
	org, user, ok := ids(w, r, tid, actor)
	if !ok {
		return
	}
	var project pgtype.UUID
	if req.ProjectID != nil {
		var err error
		if project, err = parseUUID(*req.ProjectID); err != nil {
			invalidRequest(w, r, "projectId is not valid.")
			return
		}
	}
	err := database.WithTenantTx(r.Context(), h.cfg.Pool, tid, func(tx pgx.Tx) error {
		if project.Valid {
			if _, err := h.q.WithTx(tx).GetProjectByID(r.Context(), sqlcgen.GetProjectByIDParams{OrganizationID: org, ID: project}); err != nil {
				return err
			}
		}
		// The command checks the limit again, but here the person can read why.
		return checkTargetLimit(r.Context(), h.cfg.Targets, tx, org)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project not found.")
		return
	case errors.Is(err, ErrTargetLimit):
		writeTargetLimit(w, r)
		return
	case err != nil:
		h.fail(w, r, "create link code", err)
		return
	}
	code, expiresAt, err := newLinkCode(r.Context(), h.cfg.Pool, tid, user, project, port.ChannelDiscord, purpose, h.cfg.Clock.Now().UTC())
	if err != nil {
		h.fail(w, r, "create link code", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{"command": "/vigia ligar " + code, "expiresAt": expiresAt})
}

type invitationResult struct {
	ID        string `json:"id"`
	Delivered bool   `json:"delivered"`
	// Reason is cannot_message or provider_unavailable.
	Reason string `json:"reason,omitempty"`
}

func (h *DiscordHandler) addColleague(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := authorizeOrg(w, r, h.cfg.Authorizer, h.cfg.TrustedProxies, organizations.PermProjectUpdate)
	if !ok || !h.configured(w, r) {
		return
	}
	var req struct {
		Name          string  `json:"name"`
		DiscordUserID string  `json:"discordUserId"`
		UserID        *string `json:"userId"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.DiscordUserID = strings.TrimSpace(req.DiscordUserID)
	if n := utf8.RuneCountInString(req.Name); n < 1 || n > 60 || chatName(req.Name) != req.Name {
		invalidRequest(w, r, "name must have 1 to 60 visible characters.")
		return
	}
	if !discordID.MatchString(req.DiscordUserID) {
		invalidRequest(w, r, "discordUserId must be the numeric ID of a Discord account.")
		return
	}
	org, user, ok := ids(w, r, tid, actor)
	if !ok {
		return
	}
	now := h.cfg.Clock.Now().UTC()
	dest := linkedDestination{
		id: newPgUUID(), org: org, owner: user, channel: port.ChannelDiscord, address: discordUserPrefix + req.DiscordUserID,
		name: req.Name, audience: audienceOrganization, status: statusPending, invitedAt: timestamptz(now),
	}
	if req.UserID != nil {
		member, err := parseUUID(*req.UserID)
		if err != nil {
			invalidRequest(w, r, "userId is not valid.")
			return
		}
		dest.owner, dest.audience = member, audienceUser
	}
	hmacs := h.hmacs(dest.address)

	// What needs no invitation is checked before one is counted.
	check := func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		if dest.audience == audienceUser {
			if _, err := qtx.GetActiveVerifiedMember(r.Context(), sqlcgen.GetActiveVerifiedMemberParams{OrganizationID: org, UserID: dest.owner}); err != nil {
				return err
			}
		}
		if err := h.refusedTx(r.Context(), qtx, org, hmacs); err != nil {
			return err
		}
		found, err := qtx.LockLinkedDestination(r.Context(), sqlcgen.LockLinkedDestinationParams{
			OrganizationID: org, Channel: string(port.ChannelDiscord), AddressHmacs: hmacs,
		})
		if err != nil {
			return err
		}
		if len(found) > 0 {
			return errAlreadyLinked
		}
		return checkTargetLimit(r.Context(), h.cfg.Targets, tx, org)
	}
	if err := database.WithTenantTx(r.Context(), h.cfg.Pool, tid, check); err != nil {
		h.writeInviteError(w, r, err)
		return
	}
	if !h.allowInvitation(w, r, org, hmacs[0]) {
		return
	}
	err := database.WithTenantTx(r.Context(), h.cfg.Pool, tid, func(tx pgx.Tx) error {
		if err := check(tx); err != nil {
			return err
		}
		if err := dest.saveTx(r.Context(), h.q.WithTx(tx), h.cfg.Cipher, h.cfg.AddressPepper, now); err != nil {
			return err
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.invited", dest.id.String(),
			map[string]any{"channel": string(port.ChannelDiscord), "member": dest.audience == audienceUser})
	})
	if err != nil {
		h.writeInviteError(w, r, err)
		return
	}
	h.sendInvitation(w, r, tid, org, dest.id, dest.address, now, http.StatusCreated)
}

func (h *DiscordHandler) inviteAgain(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := authorizeOrg(w, r, h.cfg.Authorizer, h.cfg.TrustedProxies, organizations.PermProjectUpdate)
	if !ok || !h.configured(w, r) {
		return
	}
	org, _, ok := ids(w, r, tid, actor)
	if !ok {
		return
	}
	id, err := parseUUID(chi.URLParam(r, "destinationId"))
	if err != nil {
		destinationNotFound(w, r)
		return
	}
	now := h.cfg.Clock.Now().UTC()
	var address string
	load := func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		inv, err := qtx.GetInvitedDestinationForUpdate(r.Context(), sqlcgen.GetInvitedDestinationForUpdateParams{OrganizationID: org, ID: id, Channel: string(port.ChannelDiscord)})
		if err != nil {
			return err
		}
		if inv.Status == statusActive {
			return errAlreadyLinked
		}
		if inv.DisabledReason != nil && *inv.DisabledReason == reasonRefused {
			return errRefused
		}
		if address, err = h.address(org, id, inv.ConfigEncrypted); err != nil {
			return err
		}
		if err := h.refusedTx(r.Context(), qtx, org, h.hmacs(address)); err != nil {
			return err
		}
		if inv.Audience == audienceUser {
			_, err = qtx.GetActiveVerifiedMember(r.Context(), sqlcgen.GetActiveVerifiedMemberParams{OrganizationID: org, UserID: inv.OwnerUserID})
		}
		return err
	}
	if err := database.WithTenantTx(r.Context(), h.cfg.Pool, tid, load); err != nil {
		h.writeInviteError(w, r, err)
		return
	}
	if !h.allowInvitation(w, r, org, h.hmacs(address)[0]) {
		return
	}
	err = database.WithTenantTx(r.Context(), h.cfg.Pool, tid, func(tx pgx.Tx) error {
		if err := load(tx); err != nil {
			return err
		}
		if err := h.q.WithTx(tx).SetInvitationState(r.Context(), sqlcgen.SetInvitationStateParams{
			OrganizationID: org, ID: id, Status: statusPending, InvitedAt: timestamptz(now), Now: timestamptz(now),
		}); err != nil {
			return err
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.invited", id.String(),
			map[string]any{"channel": string(port.ChannelDiscord), "again": true})
	})
	if err != nil {
		h.writeInviteError(w, r, err)
		return
	}
	h.sendInvitation(w, r, tid, org, id, address, now, http.StatusOK)
}

var (
	errAlreadyLinked = errors.New("notifications: already linked")
	errRefused       = errors.New("notifications: invitations refused")
)

func (h *DiscordHandler) refusedTx(ctx context.Context, qtx *sqlcgen.Queries, org pgtype.UUID, hmacs [][]byte) error {
	refused, err := qtx.HasRefused(ctx, sqlcgen.HasRefusedParams{OrganizationID: org, Channel: string(port.ChannelDiscord), AddressHmacs: hmacs})
	if err == nil && refused {
		return errRefused
	}
	return err
}

func (h *DiscordHandler) writeInviteError(w http.ResponseWriter, r *http.Request, err error) {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The invitation or the member was not found.")
	case errors.Is(err, errRefused):
		httpserver.WriteError(w, r, http.StatusConflict, "INVITATION_REFUSED", "This person refused invitations from this organization.")
	case errors.Is(err, errAlreadyLinked), errors.As(err, &pgErr) && pgErr.Code == "23505":
		httpserver.WriteError(w, r, http.StatusConflict, "CONFLICT", "This Discord account is already in this organization.")
	case errors.Is(err, ErrTargetLimit):
		writeTargetLimit(w, r)
	default:
		h.fail(w, r, "invite to discord", err)
	}
}

// allowInvitation counts one invitation. The two limits answer the same, so
// that nobody learns that another organization invited the same person.
func (h *DiscordHandler) allowInvitation(w http.ResponseWriter, r *http.Request, org pgtype.UUID, address []byte) bool {
	return h.allow(w, r, "invite:org:"+org.String(), invitationsPerOrgPerDay, 24*time.Hour) &&
		h.allow(w, r, "invite:person:"+hex.EncodeToString(address), invitationsPerPersonPerDay, 24*time.Hour)
}

// sendInvitation asks the person, and answers the request with the result. The
// invitation is already stored: when it cannot be delivered, the list says why.
func (h *DiscordHandler) sendInvitation(w http.ResponseWriter, r *http.Request, tid database.TenantID, org, id pgtype.UUID, address string, now time.Time, status int) {
	name := ""
	err := database.WithTenantTx(r.Context(), h.cfg.Pool, tid, func(tx pgx.Tx) error {
		d, err := h.q.WithTx(tx).DescribeLinkedDestination(r.Context(), sqlcgen.DescribeLinkedDestinationParams{OrganizationID: org, ID: id})
		name = describe(d)
		return err
	})
	if err != nil {
		h.fail(w, r, "describe invitation", err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), defaultSendTimeout)
	defer cancel()
	_, sendErr := h.cfg.Sender.Send(ctx, port.Destination{Channel: port.ChannelDiscord, DestinationID: id.String(), Address: address}, port.OutboundMessage{
		IdempotencyKey: "invite:" + id.String() + ":" + strconv.FormatInt(now.UnixNano(), 10), TemplateID: "invitation", TemplateVersion: TemplateVersionV1,
		TextBody: name + " quer enviar-te alertas do Vigia por mensagem privada.\n" +
			"O Vigia avisa quando um site ou uma aplicação dessa organização falha.\n" +
			"Só recebes alertas se aceitares. Podes parar quando quiseres, com /vigia parar.",
		TriggeredAt: now,
		Actions: []port.Action{
			{ID: invitationAction(actionAccept, org, id), Label: "Aceitar", Primary: true},
			{ID: invitationAction(actionRefuse, org, id), Label: "Recusar"},
		},
	})
	out := invitationResult{ID: id.String(), Delivered: sendErr == nil}
	if sendErr != nil {
		class, code, _ := port.ClassifyError(sendErr)
		out.Reason = inviteUnavailable
		if class == port.ErrClassInvalidDestination || class == port.ErrClassPermanent {
			out.Reason = inviteBlocked
		}
		h.cfg.Logger.WarnContext(r.Context(), "invitation not delivered", "destination_id", id.String(), "code", code)
		// The person may close the window meanwhile; the list must still know.
		saveCtx, cancelSave := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancelSave()
		if err := database.WithTenantTx(saveCtx, h.cfg.Pool, tid, func(tx pgx.Tx) error {
			return h.q.WithTx(tx).SaveInvitationFailure(saveCtx, sqlcgen.SaveInvitationFailureParams{
				OrganizationID: org, ID: id, DisabledReason: &out.Reason, UpdatedAt: timestamptz(now),
			})
		}); err != nil {
			h.fail(w, r, "save invitation", err)
			return
		}
	}
	httpserver.WriteJSON(w, status, out)
}

func (h *DiscordHandler) test(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := authorizeOrg(w, r, h.cfg.Authorizer, h.cfg.TrustedProxies, organizations.PermProjectRead)
	if !ok || !h.configured(w, r) {
		return
	}
	rows, _, ok := h.visible(w, r, tid, actor)
	if !ok {
		return
	}
	var row *sqlcgen.ListUserNotificationDestinationsRow
	for i := range rows {
		if rows[i].ID.String() == strings.ToLower(chi.URLParam(r, "destinationId")) {
			row = &rows[i]
		}
	}
	if row == nil {
		destinationNotFound(w, r)
		return
	}
	if row.Status != statusActive {
		httpserver.WriteError(w, r, http.StatusConflict, "INVALID_STATE", "This destination is not active.")
		return
	}
	if !h.allow(w, r, "test:"+row.ID.String(), webhookTestRateLimit, webhookRateLimitWindow) {
		return
	}
	address, err := h.address(row.OrganizationID, row.ID, row.ConfigEncrypted)
	if err != nil {
		h.fail(w, r, "read destination", err)
		return
	}
	now := h.cfg.Clock.Now().UTC()
	ctx, cancel := context.WithTimeout(r.Context(), defaultSendTimeout)
	defer cancel()
	_, sendErr := h.cfg.Sender.Send(ctx, port.Destination{Channel: port.ChannelDiscord, DestinationID: row.ID.String(), Address: address}, port.OutboundMessage{
		IdempotencyKey: "test:" + row.ID.String() + ":" + strconv.FormatInt(now.UnixNano(), 10), TemplateID: "test", TemplateVersion: TemplateVersionV1,
		TextBody: "Mensagem de teste do Vigia. Os alertas chegam aqui.", TriggeredAt: now,
	})
	result := "delivered"
	if sendErr != nil {
		result = "failed"
	}
	if err := database.WithTenantTx(r.Context(), h.cfg.Pool, tid, func(tx pgx.Tx) error {
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.tested", row.ID.String(),
			map[string]any{"channel": string(port.ChannelDiscord), "result": result})
	}); err != nil {
		h.fail(w, r, "audit test", err)
		return
	}
	class, code, _ := port.ClassifyError(sendErr)
	switch {
	case sendErr == nil:
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"delivered": true})
	case class == port.ErrClassInvalidDestination:
		httpserver.WriteError(w, r, http.StatusUnprocessableEntity, "DESTINATION_UNREACHABLE", "Discord does not let the bot write there. Check that the bot is in the server and may send messages.")
	default:
		h.cfg.Logger.WarnContext(r.Context(), "test not delivered", "destination_id", row.ID.String(), "code", code)
		httpserver.WriteError(w, r, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "Discord did not accept the message.")
	}
}

func (h *DiscordHandler) configured(w http.ResponseWriter, r *http.Request) bool {
	if h.cfg.Sender == nil || h.cfg.Limiter == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Discord is not configured in this installation.")
		return false
	}
	return true
}

func (h *DiscordHandler) allow(w http.ResponseWriter, r *http.Request, key string, limit int, window time.Duration) bool {
	res, err := h.cfg.Limiter.Allow(r.Context(), "notif:discord:"+key, limit, window)
	if err != nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Rate limiter unavailable.")
		return false
	}
	if !res.Allowed {
		wait := max(1, int(math.Ceil(res.RetryAfter.Seconds())))
		if window >= 24*time.Hour {
			wait = int(window.Seconds()) // the exact time would tell the two limits apart
		}
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many requests. Try again later.")
		return false
	}
	return true
}

func (h *DiscordHandler) hmacs(address string) [][]byte {
	return addressHMACs(port.ChannelDiscord, address, h.cfg.AddressPepper, h.cfg.SecondPepper)
}

func (h *DiscordHandler) address(org, id pgtype.UUID, sealed []byte) (string, error) {
	plain, err := h.cfg.Cipher.Decrypt(destinationScope(org, id), sealed)
	if err != nil {
		return "", err
	}
	var cfg struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(plain, &cfg) != nil || cfg.Address == "" {
		return "", errors.New("unusable configuration") // the cause could quote the address
	}
	return cfg.Address, nil
}

func (h *DiscordHandler) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	h.cfg.Logger.ErrorContext(r.Context(), what+" failed", "error", err)
	httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
}

func ids(w http.ResponseWriter, r *http.Request, tid database.TenantID, actor organizations.Actor) (org, user pgtype.UUID, ok bool) {
	org, err := parseUUID(tid.String())
	user, err2 := parseUUID(actor.UserID)
	if err != nil || err2 != nil {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return org, user, false
	}
	return org, user, true
}

func invalidRequest(w http.ResponseWriter, r *http.Request, message string) {
	httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", message)
}

func destinationNotFound(w http.ResponseWriter, r *http.Request) {
	httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Notification destination not found.")
}

// addressHMACs are the indexes an address may be stored under.
func addressHMACs(ch port.Channel, address string, peppers ...[]byte) [][]byte {
	var out [][]byte
	for _, pepper := range peppers {
		if sum := ComputeAddressHMAC(pepper, ch, address); len(sum) > 0 {
			out = append(out, sum)
		}
	}
	return out
}

// maskID shows only the end of an address like "user:123456789012345678".
func maskID(address string) string {
	if len(address) < 4 {
		return "••••"
	}
	return "•••• " + address[len(address)-4:]
}
