package service

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// Notifications (#221) — deciding whether something is worth sending.
//
// This file contains no HTTP. Its whole job is to answer "should the operator
// hear about this", which is the difference between a useful feature and a
// channel nobody can read. Two rules do the work:
//
//   - Edge triggering. A failing certificate is re-checked every six hours and
//     a failing DDNS record every five minutes. Sending on every occurrence
//     would say the same thing four times a day, or 288. So a message is
//     produced only when (event, subject) changes state.
//   - Batching. The peak measured hour held 1,566 blocked requests. Anything
//     request-scoped is coalesced into one message with a count.

// notifyStore is the slice of the repository this service needs. It exists so
// the emission rules can be tested without a database — those rules are the
// part that would flood somebody's phone if they were wrong.
type notifyStore interface {
	TablesExist(ctx context.Context) (bool, error)
	GetState(ctx context.Context, eventKey, subject string) (string, error)
	SetState(ctx context.Context, eventKey, subject, label, state, detail string) error
	SetSubjectLabel(ctx context.Context, eventKey, subject, label string) error
	ChannelsForEvent(ctx context.Context, eventKey string) ([]model.NotificationChannel, error)
	ChannelsForDigestEvent(ctx context.Context, eventKey string) ([]model.NotificationChannel, error)
	Enqueue(ctx context.Context, channelID, eventKey string, payload model.RenderedMessage) error
	EnqueueForDigest(ctx context.Context, channelID, eventKey string, payload model.RenderedMessage) error
}

// allowedFields is the whole vocabulary a payload may carry.
//
// It is an allowlist rather than a denylist on purpose. A denylist has to
// predict every sensitive field a future caller might pass; this cannot leak a
// field nobody thought about. Request headers, cookies, raw_log, rule_data,
// user-agent and the full request URI are absent deliberately: of 1,106
// ModSecurity rows measured over 30 days, 476 contained an authorization value,
// and a notification is by definition sent off the operator's network.
var allowedFields = map[string]bool{
	"event": true, "time": true, "host": true, "ip": true, "country": true,
	"reason": true, "count": true, "detail": true, "instance": true, "subject": true,
	// Disk alerts (D2): sizes and codes only, nothing that came from a
	// request. action says what NPG does about a critical database disk (D3).
	"free": true, "growth_per_day": true, "days_to_full": true, "roles": true, "action": true,
}

const (
	stateOK      = "ok"
	stateFailing = "failing"
	// batchWindow bounds how long a burst is held before it is summarised.
	batchWindow = 5 * time.Minute
	// batchSubjectsShown caps how many examples a coalesced message names.
	batchSubjectsShown = 3
)

type batch struct {
	count    int
	first    time.Time
	subjects []string
	fields   map[string]string
}

type NotificationService struct {
	store notifyStore

	mu      sync.Mutex
	batches map[string]*batch
}

func NewNotificationService(repo *repository.NotificationRepository) *NotificationService {
	return NewNotificationServiceWithStore(repo)
}

func NewNotificationServiceWithStore(store notifyStore) *NotificationService {
	return &NotificationService{store: store, batches: map[string]*batch{}}
}

// EmitTransition reports that a subject is either failing or healthy. A message
// is produced only when that differs from what was last recorded.
//
// The recovery message travels under its own event key — cert.renewal_failed
// becomes cert.renewed — so a channel that only subscribed to failures is not
// told about recoveries it did not ask for.
//
// Without the notification schema it does nothing. A database that cannot be
// reached is an error, though: the transition was not recorded, and a caller
// that keeps its own copy of the state (DiskGuard) must try again.
func (s *NotificationService) EmitTransition(ctx context.Context, eventKey, subject string, failing bool, detail string, fields map[string]string) error {
	if ok, err := s.available(ctx); !ok {
		return err
	}

	want := stateOK
	if failing {
		want = stateFailing
	}
	// The subject is an identity — a certificate's UUID — because the state has
	// to survive the thing being renamed. Nobody can read a UUID, so the
	// caller's host field is carried alongside it as the label and is what
	// every message and the digest actually print.
	label := firstNonEmpty(fields["host"], fields["subject"], subject)

	previous, err := s.store.GetState(ctx, eventKey, subject)
	if err != nil {
		return err
	}
	if previous == want {
		// Nothing to announce, but this is the only moment a long-running
		// failure is looked at again — so it is where a row written before
		// labels existed gets its readable name.
		return s.store.SetSubjectLabel(ctx, eventKey, subject, label)
	}
	// An unseen subject that is already healthy is not news.
	if previous == "" && !failing {
		return s.store.SetState(ctx, eventKey, subject, label, want, detail)
	}
	if err := s.store.SetState(ctx, eventKey, subject, label, want, detail); err != nil {
		return err
	}

	key := eventKey
	severity := "error"
	// A failure the catalogue calls a warning — a disk at 85% — is not a red
	// "Problem". Every key that used this path before is "error" in the
	// catalogue, so their messages are unchanged.
	if model.SeverityOf(eventKey) == "warning" {
		severity = "warning"
	}
	if !failing {
		key = recoveryKeyFor(eventKey)
		if key == "" {
			// Recorded, not announced: another key tells this story (critical
			// disk usage recovers through disk.space_recovered, below 80%).
			return nil
		}
		severity = "resolved"
	}

	payload := s.buildPayload(key, severity, label, detail, fields)
	return s.fanOut(ctx, key, payload)
}

// Transition is one subject of EmitTransitions.
type Transition struct {
	Subject string // the identity the state is kept under
	Label   string // what a message calls it
	Detail  string
	Reason  string
}

// transitionsPerMessage is how many subjects that changed together still get a
// message each. A machine with twenty sites that goes down is one event.
const transitionsPerMessage = 3

// EmitTransitions is EmitTransition for subjects checked together: when many
// change at once, one message names them all.
func (s *NotificationService) EmitTransitions(ctx context.Context, eventKey string, failing bool, items []Transition) error {
	if ok, err := s.available(ctx); !ok {
		return err
	}
	want := stateOK
	if failing {
		want = stateFailing
	}
	var changed []Transition
	for _, it := range items {
		previous, err := s.store.GetState(ctx, eventKey, it.Subject)
		if err != nil {
			return err
		}
		if previous != want && (failing || previous != "") {
			changed = append(changed, it)
		}
	}
	if len(changed) <= transitionsPerMessage {
		for _, it := range changed {
			if err := s.EmitTransition(ctx, eventKey, it.Subject, failing, it.Detail, map[string]string{"host": it.Label, "reason": it.Reason}); err != nil {
				return err
			}
		}
		return nil
	}

	names := make([]string, len(changed))
	for i, it := range changed {
		names[i] = it.Label
	}
	key, severity := eventKey, "error"
	if !failing {
		key, severity = recoveryKeyFor(eventKey), "resolved"
	}
	shown := names
	if len(shown) > 10 {
		shown = append(append([]string{}, names[:10]...), "…")
	}
	// The message first: when the states cannot be recorded, the next round says
	// it again instead of never.
	if key != "" {
		if err := s.fanOut(ctx, key, s.buildPayload(key, severity, fmt.Sprintf("%s +%d", names[0], len(names)-1), strings.Join(shown, ", "),
			map[string]string{"count": strconv.Itoa(len(names))})); err != nil {
			return err
		}
	}
	for _, it := range changed {
		if err := s.store.SetState(ctx, eventKey, it.Subject, it.Label, want, it.Detail); err != nil {
			return err
		}
	}
	return nil
}

// ResolveQuietly marks a subject healthy without telling anyone. DiskGuard uses
// it for a filesystem that is no longer measured (the database moved to
// another disk): its last state would otherwise sit in the digest's "still
// failing" section forever, and announcing a recovery that did not happen
// would be worse. The state's detail says so (quietlyResolved), so that the
// close is not taken for a recovery later.
func (s *NotificationService) ResolveQuietly(ctx context.Context, eventKey, subject string) error {
	if ok, err := s.available(ctx); !ok {
		return err
	}
	return s.store.SetState(ctx, eventKey, subject, "", stateOK, quietlyResolved)
}

// quietlyResolved is the detail of a state ResolveQuietly recorded: "ok"
// because the subject is no longer watched, not because it was seen to
// recover. Nothing shows the detail of an "ok" state; DiskGuard reads it so
// that a quiet close does not hold the next warning the way a recovery does.
const quietlyResolved = "closed quietly: no longer measured"

// isQuietlyResolved reports whether a recorded state is one ResolveQuietly
// wrote.
func isQuietlyResolved(s model.NotificationState) bool {
	return s.State == stateOK && s.LastDetail == quietlyResolved
}

// available reports whether notifications can be recorded: false with a nil
// error when the schema is missing (nothing to do), false with the error when
// the database could not be asked.
func (s *NotificationService) available(ctx context.Context) (bool, error) {
	if s == nil || s.store == nil {
		return false, nil
	}
	return s.store.TablesExist(ctx)
}

// EmitBatched records a high-frequency event. Nothing is sent until FlushBatches
// runs, which the dispatcher does every batchWindow.
func (s *NotificationService) EmitBatched(ctx context.Context, eventKey string, fields map[string]string) error {
	if ok, err := s.available(ctx); !ok {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	b := s.batches[eventKey]
	if b == nil {
		b = &batch{first: time.Now(), fields: map[string]string{}}
		s.batches[eventKey] = b
	}
	b.count++
	// The first few subjects are worth naming; after that the count carries the
	// information and the message stays readable.
	if subject := firstNonEmpty(fields["ip"], fields["subject"], fields["host"]); subject != "" {
		if len(b.subjects) < batchSubjectsShown && !contains(b.subjects, subject) {
			b.subjects = append(b.subjects, subject)
		}
	}
	for k, v := range fields {
		if allowedFields[k] && b.fields[k] == "" {
			b.fields[k] = v
		}
	}
	return nil
}

// FlushBatches turns every pending burst into one message each.
func (s *NotificationService) FlushBatches(ctx context.Context) {
	if s == nil || s.store == nil {
		return
	}
	s.mu.Lock()
	pending := s.batches
	s.batches = map[string]*batch{}
	s.mu.Unlock()

	keys := make([]string, 0, len(pending))
	for k := range pending {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic order, which makes the tests honest

	for _, eventKey := range keys {
		b := pending[eventKey]
		if b.count == 0 {
			continue
		}
		fields := map[string]string{}
		for k, v := range b.fields {
			fields[k] = v
		}
		fields["count"] = strconv.Itoa(b.count)
		subject := strings.Join(b.subjects, ", ")
		if b.count > len(b.subjects) {
			subject = fmt.Sprintf("%s and %d more", subject, b.count-len(b.subjects))
		}
		payload := s.buildPayload(eventKey, "warning", subject, "", fields)
		if err := s.fanOut(ctx, eventKey, payload); err != nil {
			log.Printf("[Notify] failed to enqueue %s: %v", eventKey, err)
		}
	}
}

// buildPayload assembles the message. Every field passes through the allowlist,
// so a caller cannot widen what leaves the box by passing an extra key.
func (s *NotificationService) buildPayload(eventKey, severity, subject, detail string, fields map[string]string) model.RenderedMessage {
	now := time.Now()
	out := map[string]string{
		"event": eventKey,
		"time":  now.Format(time.RFC3339),
	}
	for k, v := range fields {
		if allowedFields[k] {
			out[k] = v
		}
	}
	if subject != "" {
		out["subject"] = subject
	}
	// It stays when it says something the host line does not — a coalesced
	// "192.0.2.5 and 2 more", for instance.
	dropRedundantSubject(out)
	if detail != "" {
		out["detail"] = detail
	}

	text := eventKey
	if subject != "" {
		text += " — " + subject
	}
	if detail != "" {
		text += ": " + detail
	}
	return model.RenderedMessage{
		Event:    eventKey,
		Severity: severity,
		Text:     text,
		Fields:   out,
		At:       now,
	}
}

// fanOut writes one outbox row per subscribed channel, applying the channel's
// template when it has one.
func (s *NotificationService) fanOut(ctx context.Context, eventKey string, payload model.RenderedMessage) error {
	channels, err := s.store.ChannelsForEvent(ctx, eventKey)
	if err != nil {
		return err
	}
	for _, ch := range channels {
		msg := payload
		if strings.TrimSpace(ch.Template) != "" {
			msg.Text = model.Render(ch.Template, payload.Fields)
		}
		if err := s.store.Enqueue(ctx, ch.ID, eventKey, msg); err != nil {
			return err
		}
	}

	// Channels that asked for this event in the summary only. The occurrence is
	// parked rather than dropped: before this, "summary only" removed the key
	// from events and nothing ever read digest_events, so the UI's third state
	// was an elaborate way to spell "off".
	digestOnly, err := s.store.ChannelsForDigestEvent(ctx, eventKey)
	if err != nil {
		return err
	}
	for _, ch := range digestOnly {
		if err := s.store.EnqueueForDigest(ctx, ch.ID, eventKey, payload); err != nil {
			return err
		}
	}
	return nil
}

// recoveryKeyFor maps a failure key to the key its recovery is announced under.
// Events with no distinct recovery key announce recovery under their own key,
// which a channel subscribed to the failure already receives. An empty key
// means the recovery is recorded but not announced.
func recoveryKeyFor(failureKey string) string {
	switch failureKey {
	case "cert.renewal_failed":
		return "cert.renewed"
	case "ddns.sync_failed":
		return "ddns.recovered"
	case "disk.space_low":
		return "disk.space_recovered"
	case eventHostDown:
		return eventHostRecovered
	case "disk.space_critical":
		// Silent: 91% -> 84% is still "low". The single recovery message comes
		// from disk.space_low once usage drops below the recover line.
		return ""
	default:
		return failureKey
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func contains(haystack []string, needle string) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}
