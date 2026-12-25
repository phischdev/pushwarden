// Package push reports new requests by Web Push. The server alone decides which device rings and when: Safari
// must show every push it receives, so the service worker cannot suppress any.
package push

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

const (
	// SecondStage: for this long only devices with an open app ring.
	SecondStage = 10 * time.Second

	payload = `{"title":"Warden","body":"New approval request"}`

	presenceTTL = 10 * time.Second
	// seenGrace: how long an app in the foreground may take to confirm that it shows the request.
	seenGrace  = 3 * time.Second
	agentLimit = 30 * time.Second
	// startHold: after a restart the foreground state is only known after the next heartbeat (every 5 s).
	// Without this pause every device would ring although the user is looking at the app.
	startHold    = 6 * time.Second
	sendTimeout  = 10 * time.Second
	dialTimeout  = 5 * time.Second
	stopGrace    = 3 * time.Second
	retryPending = 2 * time.Second
	cleanEvery   = time.Minute
	maxTTL       = 300 * time.Second
	// Limits for confirmations of requests that the poll has not reported yet.
	maxItems     = 10000
	maxRequestID = 200
	maxTabs      = 8
	maxTabID     = 64
)

// Source says which requests are still open (airlock.Client implements it).
type Source interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
}

// HaltState reports the emergency stop (decide.Decider implements it).
type HaltState interface {
	Halted(ctx context.Context) (bool, error)
}

type Config struct {
	// Subject is the contact for the push service, "mailto:..." or "https://...".
	Subject string
	// HTTP and Now are for tests; empty means NewHTTPClient and time.Now.
	HTTP webpush.HTTPClient
	Now  func() time.Time
}

type item struct {
	// seq rises with every change from outside, so an older poll deletes nothing newer.
	seq uint64
	// known: reported by the poll. Otherwise there is only an early confirmation from the page.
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
	presence  map[string]map[string]presence // session, tab
	last      map[route]time.Time
	holdUntil time.Time
	nextClean time.Time
}

// New loads the notification state and creates the push key on the first start (in the database, file mode
// 0600).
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
		return nil, errors.New("push: stored key is invalid")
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

// PublicKey is the applicationServerKey for pushManager.subscribe.
func (p *Pusher) PublicKey() string { return p.pub }

// Subscribe replaces the session's push subscription. Errors: ErrSubscription, store.ErrNotFound.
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

// Resumed belongs after lifting the emergency stop: whatever is still open is reported now.
func (p *Pusher) Resumed() { p.wake() }

func (p *Pusher) wake() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// item creates the entry if needed; p.mu must be held (except in New).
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

// NotifyNew reports open requests and returns at once. Known IDs change nothing.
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
