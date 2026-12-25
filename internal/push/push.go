// Package push meldet neue Anfragen per Web Push. Wer wann klingelt, entscheidet allein der Server:
// Safari muss jeden empfangenen Push anzeigen, der Service Worker kann also nichts mehr unterdrücken.
package push

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

const (
	// SecondStage: So lange klingeln nur Geräte mit offener App.
	SecondStage = 10 * time.Second

	payload = `{"title":"Warden","body":"New approval request"}`

	presenceTTL = 10 * time.Second
	// seenGrace: So lange darf eine App im Vordergrund brauchen, um die Anzeige zu bestätigen.
	seenGrace  = 3 * time.Second
	agentLimit = 30 * time.Second
	// startHold: Nach einem Neustart ist der Vordergrund erst nach dem nächsten Lebenszeichen
	// (alle 5 s) bekannt. Ohne Pause klingelte es überall, obwohl der Nutzer gerade hinsieht.
	startHold    = 6 * time.Second
	sendTimeout  = 10 * time.Second
	dialTimeout  = 5 * time.Second
	stopGrace    = 3 * time.Second
	retryPending = 2 * time.Second
	cleanEvery   = time.Minute
	maxTTL       = 300 * time.Second
	// Grenzen für Bestätigungen zu Anfragen, die der Abgleich noch nicht gemeldet hat.
	maxItems     = 10000
	maxRequestID = 200
	maxTabs      = 8
	maxTabID     = 64
)

// Source sagt, welche Anfragen noch offen sind (airlock.Client erfüllt das).
type Source interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
}

// HaltState meldet das Notfall-Aus (decide.Decider erfüllt das).
type HaltState interface {
	Halted(ctx context.Context) (bool, error)
}

type Config struct {
	// Subject ist die Kontaktangabe für den Push-Dienst, "mailto:..." oder "https://...".
	Subject string
	// HTTP und Now sind für Tests; leer heißt NewHTTPClient und time.Now.
	HTTP webpush.HTTPClient
	Now  func() time.Time
}

type presence struct {
	at, since  time.Time // since: seit wann ununterbrochen im Vordergrund
	foreground bool
}

// app fasst die frischen Tabs einer Sitzung zusammen.
type app struct {
	foreground bool
	since      time.Time
}

type item struct {
	// seq steigt bei jeder Änderung von außen; damit löscht ein älterer Abgleich nichts Neueres.
	seq uint64
	// known: vom Abgleich gemeldet. Sonst gibt es nur eine frühe Bestätigung der Seite.
	known    bool
	added    time.Time
	fetched  bool
	agent    string
	expires  time.Time
	base     time.Time
	everyone bool
	dirty    bool
	sent     map[string]bool
	seen     map[string]bool
}

type route struct{ agent, device string }

type job struct {
	route
	sub store.PushSub
	ids []string
	ttl time.Duration
}

type Pusher struct {
	st      *store.Store
	src     Source
	halt    HaltState
	http    webpush.HTTPClient
	now     func() time.Time
	subject string
	pub     string
	priv    string
	kick    chan struct{}
	sends   sync.WaitGroup

	mu        sync.Mutex
	seq       uint64
	items     map[string]*item
	presence  map[string]map[string]presence // Sitzung, Tab
	last      map[route]time.Time
	holdUntil time.Time
	nextClean time.Time
}

// New lädt den Meldestand und erzeugt beim ersten Start den Push-Schlüssel (in der DB, Datei 0600).
func New(ctx context.Context, st *store.Store, src Source, halt HaltState, cfg Config) (*Pusher, error) {
	p := &Pusher{st: st, src: src, halt: halt, http: cfg.HTTP, now: cfg.Now, kick: make(chan struct{}, 1),
		items: map[string]*item{}, presence: map[string]map[string]presence{}, last: map[route]time.Time{}}
	var err error
	if p.subject, err = Subject(cfg.Subject); err != nil {
		return nil, err
	}
	if p.http == nil {
		p.http = NewHTTPClient()
	}
	if p.now == nil {
		p.now = time.Now
	}
	fresh, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := st.VAPIDKey(ctx, fresh.Bytes())
	if err != nil {
		return nil, err
	}
	key, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("push: gespeicherter Schlüssel ist ungültig")
	}
	p.priv = base64.RawURLEncoding.EncodeToString(raw)
	p.pub = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())

	state, err := st.PushState(ctx)
	if err != nil {
		return nil, err
	}
	last, err := st.PushLast(ctx)
	if err != nil {
		return nil, err
	}
	now := p.now()
	for id, r := range state {
		it := p.item(id)
		it.known, it.added, it.base, it.everyone = true, now, r.Base, r.Everyone
		for _, d := range r.Sent {
			it.sent[d] = true
		}
		for _, s := range r.Seen {
			it.seen[s] = true
		}
	}
	for _, l := range last {
		p.last[route{l.Agent, l.Device}] = l.At
	}
	p.holdUntil = now.Add(startHold)
	return p, nil
}

// PublicKey ist der applicationServerKey für pushManager.subscribe.
func (p *Pusher) PublicKey() string { return p.pub }

// Subscribe ersetzt die Push-Anmeldung der Sitzung. Fehler: ErrSubscription, store.ErrNotFound.
func (p *Pusher) Subscribe(ctx context.Context, sessionID string, s webpush.Subscription) error {
	sub, err := checkSubscription(s)
	if err != nil {
		return err
	}
	if err := p.st.PutPushSub(ctx, sessionID, sub, p.now()); err != nil {
		return err
	}
	p.wake()
	return nil
}

// Resumed gehört hinter das Aufheben des Notfall-Aus: Was noch offen ist, wird jetzt gemeldet.
func (p *Pusher) Resumed() { p.wake() }

func (p *Pusher) wake() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// item legt bei Bedarf an; p.mu muss gehalten werden (außer in New).
func (p *Pusher) item(id string) *item {
	it := p.items[id]
	if it == nil {
		it = &item{sent: map[string]bool{}, seen: map[string]bool{}}
		p.items[id] = it
	}
	p.seq++
	it.seq = p.seq
	return it
}

// NotifyNew meldet offene Anfragen und kehrt sofort zurück. Schon bekannte IDs ändern nichts.
func (p *Pusher) NotifyNew(_ context.Context, requestIDs []string) {
	p.mu.Lock()
	for _, id := range requestIDs {
		if it := p.item(id); !it.known {
			it.known, it.added = true, p.now()
		}
	}
	p.mu.Unlock()
	p.wake()
}

// Presence ist ein Lebenszeichen eines offenen Tabs. sessionID ist die öffentliche Sitzungs-ID, denn auch
// eine App ohne Push-Anmeldung kann im Vordergrund sein. tabID wählt die Seite beim Laden zufällig;
// im Vordergrund ist die Sitzung, sobald irgendein frischer Tab es ist.
func (p *Pusher) Presence(sessionID, tabID string, foreground bool, now time.Time) {
	if len(tabID) > maxTabID {
		return
	}
	p.mu.Lock()
	old := p.presence[sessionID][tabID]
	if now.Before(old.at) {
		p.mu.Unlock()
		return
	}
	for id, tabs := range p.presence {
		maps.DeleteFunc(tabs, func(_ string, pr presence) bool { return !fresh(pr, now) })
		if len(tabs) == 0 {
			delete(p.presence, id)
		}
	}
	n := presence{at: now, since: now, foreground: foreground}
	if foreground && old.foreground && fresh(old, now) {
		n.since = old.since
	}
	tabs := p.presence[sessionID]
	if tabs == nil {
		tabs = map[string]presence{}
		p.presence[sessionID] = tabs
	}
	tabs[tabID] = n
	if len(tabs) > maxTabs {
		oldest := tabID
		for id, pr := range tabs {
			if pr.at.Before(tabs[oldest].at) {
				oldest = id
			}
		}
		delete(tabs, oldest)
	}
	p.mu.Unlock()
	p.wake()
}

func fresh(pr presence, now time.Time) bool { return now.Sub(pr.at) < presenceTTL }

// Seen bestätigt, dass die App dieser Sitzung die Anfrage anzeigt.
func (p *Pusher) Seen(sessionID, requestID string) {
	if requestID == "" || len(requestID) > maxRequestID {
		return
	}
	p.mu.Lock()
	it := p.items[requestID]
	if it != nil && it.seen[sessionID] || it == nil && len(p.items) >= maxItems {
		p.mu.Unlock()
		return
	}
	p.item(requestID).seen[sessionID] = true
	p.mu.Unlock()
	if err := p.st.MarkSeen(context.Background(), requestID, sessionID); err != nil {
		slog.Error("Push: Bestätigung nicht gespeichert", "fehler", err)
	}
	p.wake()
}

// Forget verwirft die Presence einer beendeten Sitzung sofort statt nach 10 s.
func (p *Pusher) Forget(sessionID string) {
	p.mu.Lock()
	delete(p.presence, sessionID)
	p.mu.Unlock()
	p.wake()
}

// Run verschickt, bis ctx endet, und gibt laufenden Pushes dann noch kurz Zeit.
func (p *Pusher) Run(ctx context.Context) {
	sendCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	for {
		var timer *time.Timer
		var c <-chan time.Time
		if next := p.step(ctx, sendCtx); !next.IsZero() {
			timer = time.NewTimer(next.Sub(p.now()))
			c = timer.C
		}
		select {
		case <-ctx.Done():
		case <-p.kick:
		case <-c:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			stop := time.AfterFunc(stopGrace, cancel)
			p.sends.Wait()
			stop.Stop()
			return
		}
	}
}

// step verschickt alles Fällige und nennt den nächsten Zeitpunkt, an dem sich etwas ändern kann.
func (p *Pusher) step(ctx, sendCtx context.Context) time.Time {
	now := p.now()
	p.mu.Lock()
	idle, hold := len(p.items) == 0, p.holdUntil
	p.mu.Unlock()
	if idle {
		return time.Time{}
	}
	if now.Before(hold) {
		return hold
	}
	halted, err := p.halt.Halted(ctx)
	if err != nil {
		return p.failed(ctx, "Notfall-Aus nicht lesbar", err)
	}
	targets, err := p.st.PushTargets(ctx, now)
	if err != nil {
		return p.failed(ctx, "Geräte nicht lesbar", err)
	}
	p.mu.Lock()
	jobs, next := p.planUnlessHalted(halted, now, targets, nil)
	fetch := len(jobs) > 0 || !now.Before(p.nextClean) || !halted && p.unfetched()
	seq := p.seq
	dirty := p.takeDirty()
	p.mu.Unlock()
	p.save(ctx, dirty, nil, now)
	if next = earlier(next, p.nextClean); !fetch {
		return next
	}

	reqs, err := p.src.Pending(ctx)
	if err != nil {
		return p.failed(ctx, "offene Anfragen nicht abrufbar", err)
	}
	// Die Abfrage kann Sekunden dauern, inzwischen kann eine Sitzung beendet oder das Notfall-Aus
	// gedrückt worden sein.
	now = p.now()
	if halted, err = p.halt.Halted(ctx); err != nil {
		return p.failed(ctx, "Notfall-Aus nicht lesbar", err)
	}
	if targets, err = p.st.PushTargets(ctx, now); err != nil {
		return p.failed(ctx, "Geräte nicht lesbar", err)
	}
	open := make(map[string]airlock.Request, len(reqs))
	for _, r := range reqs {
		open[r.ID] = r
	}
	p.mu.Lock()
	gone := p.prune(open, seq)
	jobs, next = p.planUnlessHalted(halted, now, targets, open)
	for _, j := range jobs {
		for _, id := range j.ids {
			p.items[id].sent[j.device] = true
		}
		p.last[j.route] = now
	}
	p.nextClean = now.Add(cleanEvery)
	dirty = p.takeDirty()
	if len(p.items) > 0 {
		next = earlier(next, p.nextClean)
	}
	p.mu.Unlock()

	if len(gone) > 0 {
		if err := p.st.DeletePush(ctx, gone); err != nil {
			slog.Error("Push: Aufräumen fehlgeschlagen", "fehler", err)
		}
	}
	// Erst merken, dann senden: Nach einem Absturz fehlt eher ein Push, als dass einer doppelt kommt.
	p.save(ctx, dirty, jobs, now)
	for _, j := range jobs {
		p.sends.Go(func() { p.send(sendCtx, j) })
	}
	return next
}

func (p *Pusher) failed(ctx context.Context, what string, err error) time.Time {
	if ctx.Err() == nil {
		slog.Warn("Push: "+what, "fehler", err)
	}
	return p.now().Add(retryPending)
}

func (p *Pusher) unfetched() bool {
	for _, it := range p.items {
		if it.known && !it.fetched {
			return true
		}
	}
	return false
}

// prune entfernt Erledigtes, aber nichts, was erst während der Abfrage dazukam.
func (p *Pusher) prune(open map[string]airlock.Request, seq uint64) []string {
	var gone []string
	for id, it := range p.items {
		if r, ok := open[id]; ok {
			it.fetched, it.agent, it.expires = true, r.AgentID, r.ExpiresAt
		} else if it.seq <= seq {
			delete(p.items, id)
			gone = append(gone, id)
		}
	}
	return gone
}

func (p *Pusher) takeDirty() []store.PushRequest {
	var out []store.PushRequest
	for id, it := range p.items {
		if it.dirty {
			it.dirty = false
			out = append(out, store.PushRequest{ID: id, Base: it.base, Everyone: it.everyone})
		}
	}
	return out
}

func (p *Pusher) save(ctx context.Context, dirty []store.PushRequest, jobs []job, now time.Time) {
	if len(dirty) == 0 && len(jobs) == 0 {
		return
	}
	var sent []store.PushSent
	var last []store.PushLast
	for _, j := range jobs {
		for _, id := range j.ids {
			sent = append(sent, store.PushSent{RequestID: id, Device: j.device})
		}
		last = append(last, store.PushLast{Agent: j.agent, Device: j.device, At: now})
	}
	// Trotz Fehler wird gesendet: Im Speicher ist der Stand richtig, und ein verschluckter Push wiegt schwerer.
	if err := p.st.SavePush(context.WithoutCancel(ctx), dirty, sent, last, now.Add(-agentLimit)); err != nil {
		slog.Error("Push: Stand nicht gespeichert", "fehler", err)
	}
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

func device(s *store.PushSub) string {
	h := sha256.Sum256([]byte(s.Endpoint))
	return hex.EncodeToString(h[:])
}

// planUnlessHalted: Bei Notfall-Aus lässt sich nichts freigeben, also klingelt nichts und gilt nichts
// als gemeldet. Nach dem Aufheben beginnt die Staffelung von vorn.
func (p *Pusher) planUnlessHalted(halted bool, now time.Time, targets []store.PushTarget, open map[string]airlock.Request) ([]job, time.Time) {
	if !halted {
		return p.plan(now, targets, open)
	}
	for _, it := range p.items {
		it.base, it.dirty = time.Time{}, false
	}
	return nil, time.Time{}
}

// plan berechnet, welches Gerät jetzt für welchen Agenten klingelt. Ohne open ist es ein Probelauf
// ohne Wissen, was noch offen ist. p.mu muss gehalten werden.
func (p *Pusher) plan(now time.Time, targets []store.PushTarget, open map[string]airlock.Request) ([]job, time.Time) {
	var next time.Time
	openApps := map[string]app{}
	canPushOpen := false
	for _, t := range targets {
		for _, pr := range p.presence[t.SessionID] {
			if !fresh(pr, now) {
				continue
			}
			a := openApps[t.SessionID]
			if pr.foreground {
				if !a.foreground || pr.since.Before(a.since) {
					a.since = pr.since
				}
				a.foreground = true
			}
			openApps[t.SessionID] = a
			canPushOpen = canPushOpen || t.Sub != nil
			next = earlier(next, pr.at.Add(presenceTTL))
		}
	}

	active := map[string][]string{} // Agent -> Anfragen, die nicht im Vordergrund gezeigt werden
	due := map[route]store.PushSub{}
	for id, it := range p.items {
		if _, ok := open[id]; !it.known || open != nil && !ok {
			continue
		}
		seen, wait := foreground(it, openApps, now)
		if seen {
			// Geht der Fokus verloren, beginnt die Staffelung von vorn.
			it.base = time.Time{}
			continue
		}
		if !wait.IsZero() {
			next = earlier(next, wait)
			continue
		}
		if it.base.IsZero() {
			it.base, it.everyone, it.dirty = now, !canPushOpen, true
		}
		if !it.fetched {
			continue
		}
		active[it.agent] = append(active[it.agent], id)
		for _, t := range targets {
			if t.Sub == nil {
				continue
			}
			r := route{it.agent, device(t.Sub)}
			if it.sent[r.device] {
				continue
			}
			at := it.base
			if _, open := openApps[t.SessionID]; !it.everyone && !open {
				at = at.Add(SecondStage)
			}
			if l, ok := p.last[r]; ok && l.Add(agentLimit).After(at) {
				at = l.Add(agentLimit)
			}
			if now.Before(at) {
				next = earlier(next, at)
			} else {
				due[r] = *t.Sub
			}
		}
	}

	var jobs []job
	for r, sub := range due {
		j := job{route: r, sub: sub}
		// Wer klingelt, zeigt beim Öffnen alles: Alle offenen Anfragen des Agenten sind damit gemeldet.
		for _, id := range active[r.agent] {
			it := p.items[id]
			if it.sent[r.device] {
				continue
			}
			j.ids = append(j.ids, id)
			left := maxTTL
			if !it.expires.IsZero() {
				left = min(left, it.expires.Sub(now))
			}
			j.ttl = max(j.ttl, left, time.Second)
		}
		jobs = append(jobs, j)
	}
	return jobs, next
}

// foreground: seen, wenn eine App im Vordergrund die Anfrage zeigt; sonst bis wann noch auf eine
// Bestätigung gewartet wird (Nullzeit: gar nicht).
func foreground(it *item, openApps map[string]app, now time.Time) (seen bool, wait time.Time) {
	for session, a := range openApps {
		if !a.foreground {
			continue
		}
		if it.seen[session] {
			return true, time.Time{}
		}
		from := it.added
		if a.since.After(from) {
			from = a.since
		}
		if until := from.Add(seenGrace); now.Before(until) && until.After(wait) {
			wait = until
		}
	}
	return false, wait
}

func (p *Pusher) send(ctx context.Context, j job) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	resp, err := webpush.SendNotificationWithContext(ctx, []byte(payload),
		&webpush.Subscription{Endpoint: j.sub.Endpoint, Keys: webpush.Keys{P256dh: j.sub.P256dh, Auth: j.sub.Auth}},
		&webpush.Options{HTTPClient: p.http, Subscriber: p.subject, TTL: int(j.ttl / time.Second),
			Urgency: webpush.UrgencyHigh, VAPIDPublicKey: p.pub, VAPIDPrivateKey: p.priv})
	short := j.device[:8]
	if err != nil {
		slog.Warn("Push fehlgeschlagen", "gerät", short, "fehler", withoutURL(err))
		// Nach einem Zeitlimit kann der Push angekommen sein, nach einem Verbindungsfehler nicht.
		if notSent(err) {
			p.unmark(j)
		}
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch s := resp.StatusCode; {
	case s == http.StatusNotFound || s == http.StatusGone:
		slog.Info("Push-Anmeldung abgelaufen, entfernt", "gerät", short)
		if err := p.st.DropPushSub(context.WithoutCancel(ctx), j.sub.Endpoint); err != nil {
			slog.Error("Push-Anmeldung nicht entfernt", "fehler", err)
		}
	case s == http.StatusTooManyRequests || s >= 500:
		slog.Warn("Push-Dienst überlastet, neuer Versuch", "gerät", short, "status", s)
		p.unmark(j)
	case s >= 300:
		slog.Warn("Push abgelehnt", "gerät", short, "status", s)
	}
}

// unmark erlaubt einen neuen Versuch. Die Grenze je Agent gilt weiter, er kommt also nach 30 s.
func (p *Pusher) unmark(j job) {
	p.mu.Lock()
	for _, id := range j.ids {
		if it := p.items[id]; it != nil {
			delete(it.sent, j.device)
		}
	}
	p.mu.Unlock()
	if err := p.st.UnmarkPush(context.Background(), j.device, j.ids); err != nil {
		slog.Error("Push: Stand nicht gespeichert", "fehler", err)
	}
	p.wake()
}

// notSent: Es kam nicht einmal eine Verbindung zustande, der Push kann also nicht angekommen sein.
func notSent(err error) bool {
	op := (*net.OpError)(nil)
	return errors.Is(err, errProxy) || errors.As(err, &op) && (op.Op == "dial" || op.Op == "proxyconnect")
}

// withoutURL: Die Adresse einer Push-Anmeldung ist ein Geheimnis und gehört nicht ins Log.
func withoutURL(err error) error {
	if u := (*url.Error)(nil); errors.As(err, &u) {
		return u.Err
	}
	return err
}
