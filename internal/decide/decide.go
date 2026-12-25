// Package decide trifft Entscheidungen über Airlock-Anfragen. Nur hier wird freigegeben.
package decide

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

type Level = binding.Level

var (
	// ErrAlreadyDone: abgelaufen, anderswo entschieden oder gerade in Entscheidung.
	ErrAlreadyDone = errors.New("decide: schon erledigt")
	// ErrChanged: Die Anfrage ist nicht mehr die, für die der Finger aufgelegt wurde.
	ErrChanged = errors.New("decide: Anfrage geändert")
	ErrHalted  = errors.New("decide: Notfall-Aus ist aktiv")
	ErrLevel   = errors.New("decide: Stufe nicht erlaubt")
	// ErrCeremony: Passkey-Prüfung fehlt, ist verbraucht, abgelaufen oder ungültig.
	ErrCeremony = errors.New("decide: Passkey-Prüfung ungültig")
	// ErrUnclear: Approve wurde gesendet, der Ausgang ist unbekannt. Nie erneut senden.
	ErrUnclear = errors.New("decide: Ausgang der Freigabe unklar")
	// ErrHaltLifted: Das Notfall-Aus wurde aufgehoben, während Halt noch ablehnte oder widerrief.
	ErrHaltLifted = errors.New("decide: Notfall-Aus aufgehoben, bevor alles abgelehnt oder widerrufen war")
)

// Ergebnisse im Protokoll.
const (
	ResultApproved       = "approved"
	ResultIncomplete     = "approved, answer incomplete"
	ResultAlsoApproved   = "approved along"
	ResultSending        = "approving"
	ResultUnclear        = "unclear"
	ResultInterrupted    = "unclear, Warden was interrupted while approving"
	ResultDenied         = "denied"
	ResultBlocked        = "denied and blocked"
	ResultAlsoBlocked    = "blocked along"
	ResultDenyUnclear    = "denial unclear"
	ResultHaltDenied     = "denied by emergency stop"
	ResultHalt           = "emergency stop"
	ResultHaltIncomplete = "emergency stop, not everything denied or revoked"
	ResultSwept          = "late timed approval revoked during emergency stop"
	ResultResumed        = "emergency stop lifted"
	ResultDone           = "already done"
	ResultChanged        = "request changed"
	ResultHalted         = "blocked by emergency stop"
	ResultLevel          = "level not allowed"
	ResultCeremony       = "passkey check invalid"
	ResultFailed         = "failed"
	ResultPasskeyCode    = "code for a new passkey issued"
	ResultRevoked        = "rule revoked"
	ResultUnblocked      = "block lifted"
	ResultPaused         = "client paused"
)

const (
	ceremonyTTL  = 2 * time.Minute
	maxAssertion = 64 << 10
	// Länger als die 5 s je Aufruf im Airlock-Client, damit immer dessen Frist zuerst greift.
	approveTimeout = 10 * time.Second
	prepareTimeout = 20 * time.Second
	haltTimeout    = 30 * time.Second
)

// Airlock ist der Teil von airlock.Client, den Entscheidungen brauchen.
type Airlock interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
	Approve(ctx context.Context, id string, g *airlock.Grant) (airlock.Approved, error)
	Deny(ctx context.Context, id, reason string) error
	Grants(ctx context.Context) ([]string, error)
	RevokeGrant(ctx context.Context, id string) error
}

type Decider struct {
	st  *store.Store
	al  Airlock
	wa  *webauthn.WebAuthn
	cfg Config

	// gate: Approve hält es lesend, Halt schreibend. Damit geht nach dem Setzen des Halts kein
	// Approve mehr raus, und jedes frühere ist beantwortet, bevor die Grants widerrufen werden.
	gate sync.RWMutex
	// haltGen zählt Halts, damit ein altes Aufheben keinen neueren Halt löst.
	haltGen int
	// halted gilt ab Halt bis zum Aufheben zusätzlich zur Datenbank, damit ein Fehler dort das
	// Ablehnen und Widerrufen nicht aufhält. Nach einem Neustart gilt die Datenbank.
	halted atomic.Bool
	// inflight: Anfragen, deren Approve dieser Prozess gerade sendet.
	inflight sync.Map
	// passkeys schützt Lesen, Prüfen und Zurückschreiben des Zählers.
	passkeys sync.Mutex
}

func New(st *store.Store, al Airlock, wa *webauthn.WebAuthn, cfg Config) (*Decider, error) {
	if wa.Config.RPID == "" || wa.Config.RPAllowCrossOrigin {
		return nil, errors.New("decide: RP-ID fehlt oder fremde Origins sind erlaubt")
	}
	cfg.Harmless = maps.Clone(cfg.Harmless)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Decider{st: st, al: al, wa: wa, cfg: cfg}, nil
}

// Halted meldet im Zweifel true.
func (d *Decider) Halted(ctx context.Context) (bool, error) {
	if d.halted.Load() {
		return true, nil
	}
	return d.st.Halted(ctx)
}

func (d *Decider) checkHalt(ctx context.Context) error {
	h, err := d.Halted(ctx)
	if err != nil {
		return err
	}
	if h {
		return ErrHalted
	}
	return nil
}

// Regel-Stufen (drei Achsen): "r|Richtung|Für|Was|Dauer", z. B.
// "r|deny|session|node:firetv:elevated|15m". Der Passkey bindet die ganze Zeichenkette (binding.Digest),
// eine breitere Regel als gezeigt kann die Seite also nicht schicken.
const (
	ruleAllow, ruleDeny    = "allow", "deny"
	ruleSession, ruleAgent = "session", "agent"
	// Nur, wo jeder Aufruf einzeln freigegeben wird: „group:<Name>“ und alle Clients.
	ruleGroup, ruleEveryone = "group:", "everyone"
	ruleCall, ruleTool      = "call", "tool"
	// ruleNode: davor steht ein Knoten des Werkzeugbaums, „node:firetv“ oder „node:firetv:elevated“.
	ruleNode            = "node:"
	rule15m, ruleAlways = "15m", "immer"
	durationAlways      = int64(10 * 365 * 24 * time.Hour / time.Millisecond)
	durationQuarterHour = int64(15 * time.Minute / time.Millisecond)
)

// Rule ist eine zerlegte Regel-Stufe.
type Rule struct{ Dir, Who, What, Dur string }

// ParseRule liefert false für alles, was keine gültige Regel-Stufe ist.
func ParseRule(l Level) (Rule, bool) {
	p := strings.Split(string(l), "|")
	if len(p) != 5 || p[0] != "r" {
		return Rule{}, false
	}
	r := Rule{p[1], p[2], p[3], p[4]}
	group, isGroup := strings.CutPrefix(r.Who, ruleGroup)
	many := r.Who == ruleEveryone || isGroup && group != ""
	ok := (r.Dir == ruleAllow || r.Dir == ruleDeny) && (r.Who == ruleSession || r.Who == ruleAgent || many && r.What == ruleCall) &&
		(r.What == ruleCall || r.What == ruleTool || strings.HasPrefix(r.What, ruleNode) && len(r.What) > len(ruleNode)) &&
		(r.Dur == rule15m || r.Dur == ruleAlways)
	return r, ok
}

func ruleLevel(dir, who, what, dur string) Level {
	return Level("r|" + dir + "|" + who + "|" + what + "|" + dur)
}

// ruleLevels: alle Kombinationen, die zur Anfrage passen. Eskalierte Anfragen nur sperren, nie breit freigeben
// (Airlock nimmt sie von breiten Freigaben ohnehin aus).
func ruleLevels(r airlock.Request) []Level {
	whos := []string{ruleAgent}
	if r.Session != "" {
		whos = []string{ruleSession, ruleAgent}
	}
	if r.OneByOne() {
		return exactLevels(r)
	}
	// Kein eigenes „call“ (gleiche Argumente): das Werkzeug ist der Aufruf.
	whats := append([]string{ruleTool}, nodeWhats(r)...)
	dirs := []string{ruleAllow, ruleDeny}
	if r.Escalated {
		dirs = []string{ruleDeny}
	}
	var out []Level
	for _, dir := range dirs {
		for _, who := range whos {
			for _, what := range whats {
				for _, dur := range []string{rule15m, ruleAlways} {
					out = append(out, ruleLevel(dir, who, what, dur))
				}
			}
		}
	}
	return out
}

// exactLevels: Freigeben lässt sich nur genau dieser Aufruf. Bei einem Login hieße das ganze Werkzeug: jeder Eintrag im
// Passwortspeicher.
// Sperren geht auch breiter. Gruppen und alle Clients stehen zur Wahl, und, wenn der Agent eine schickt, die Sitzung.
func exactLevels(r airlock.Request) []Level {
	var out []Level
	add := func(dir, who, what string) {
		out = append(out, ruleLevel(dir, who, what, rule15m), ruleLevel(dir, who, what, ruleAlways))
	}
	whos := []string{ruleAgent}
	for _, g := range r.Groups {
		whos = append(whos, ruleGroup+g)
	}
	whos = append(whos, ruleEveryone)
	if r.Session != "" {
		whos = append(whos, ruleSession)
	}
	for _, who := range whos {
		if !r.Escalated {
			add(ruleAllow, who, ruleCall)
		}
		add(ruleDeny, who, ruleCall)
	}
	for _, what := range append([]string{ruleTool}, nodeWhats(r)...) {
		add(ruleDeny, ruleAgent, what)
	}
	return out
}

// nodeWhats: die Knoten über dem Werkzeug als Was einer Regel. "|" trennt die Achsen und darf darin nicht vorkommen.
func nodeWhats(r airlock.Request) []string {
	var out []string
	for _, n := range r.Nodes {
		if n != "" && !strings.Contains(n, "|") {
			out = append(out, ruleNode+n)
		}
	}
	return out
}

// Levels nennt die erlaubten Stufen, once zuerst. Leer heißt: nur ablehnen.
func (d *Decider) Levels(r airlock.Request) []Level {
	if r.Kind != "call" {
		return nil
	}
	if _, err := binding.Digest(r, binding.Once); err != nil {
		return nil
	}
	ls := []Level{binding.Once}
	var rules []Level
	if d.cfg.Rules {
		rules = ruleLevels(r)
	}
	if r.Escalated {
		return append(ls, rules...)
	}
	ls = append(ls, rules...)
	if d.cfg.CallGrants {
		ls = append(ls, binding.Session, binding.For15m)
	}
	if d.cfg.harmless(r.Tool) && !r.OneByOne() {
		ls = append(ls, binding.Tool15m)
	}
	return ls
}

func (d *Decider) checkLevel(r airlock.Request, l Level) error {
	if !slices.Contains(d.Levels(r), l) {
		return ErrLevel
	}
	return nil
}

func grantFor(l Level) (*airlock.Grant, error) {
	if r, ok := ParseRule(l); ok {
		g := &airlock.Grant{Scope: r.What, DurationMS: durationQuarterHour, SessionOnly: r.Who == ruleSession, Deny: r.Dir == ruleDeny}
		if node, ok := strings.CutPrefix(r.What, ruleNode); ok {
			g.Scope, g.Node = "node", node
		}
		if r.Dur == ruleAlways {
			g.DurationMS = durationAlways
		}
		if group, ok := strings.CutPrefix(r.Who, ruleGroup); ok {
			g.Who = airlock.Node{Kind: "group", Name: group}
		} else if r.Who == ruleEveryone {
			g.Who = airlock.Node{Kind: "everyone"}
		}
		return g, nil
	}
	switch l {
	case binding.Once:
		return nil, nil
	case binding.Session:
		return &airlock.Grant{Scope: "call", DurationMS: 3600000, SessionOnly: true}, nil
	case binding.For15m:
		return &airlock.Grant{Scope: "call", DurationMS: 900000}, nil
	case binding.Tool15m:
		return &airlock.Grant{Scope: "tool", DurationMS: 900000}, nil
	}
	return nil, ErrLevel
}

// nodeWho: Einen Knoten legt Airlock nur als Regel über Listen an. Wer gemeint ist, muss darum genannt sein: der
// Client oder die Sitzung so, wie Airlock sie in der Anfrage nennt.
func nodeWho(g *airlock.Grant, r airlock.Request) error {
	if g == nil || g.Scope != "node" || g.Who.Kind != "" {
		return nil
	}
	g.Who = airlock.Node{Kind: "agent", Name: r.AgentID}
	if g.SessionOnly {
		if r.SessionID == "" {
			return ErrLevel
		}
		g.Who, g.SessionOnly = airlock.Node{Kind: "session", Name: r.AgentID, Session: r.SessionID}, false
	}
	return nil
}

// Covered zählt andere wartende Anfragen, die Airlock bei dieser Stufe mit freigeben würde.
func (d *Decider) Covered(reqs []airlock.Request, r airlock.Request, l Level) int {
	return d.Coverage(reqs).Covered(r, l)
}

func (d *Decider) pending(ctx context.Context) ([]airlock.Request, error) {
	reqs, err := d.al.Pending(ctx)
	if err != nil {
		return nil, fmt.Errorf("decide: offene Anfragen: %w", err)
	}
	return reqs, nil
}

func find(reqs []airlock.Request, id string) (airlock.Request, bool) {
	i := slices.IndexFunc(reqs, func(r airlock.Request) bool { return r.ID == id })
	if i < 0 {
		return airlock.Request{}, false
	}
	return reqs[i], true
}

// Begin bindet die Prüfung an die Anfrage. shown ist binding.ShownDigest des Stands, den die Seite
// angezeigt hat: Freigegeben wird nur, was der Nutzer auch gesehen hat.
func (d *Decider) Begin(ctx context.Context, sessionID, requestID string, l Level, shown [32]byte) (*protocol.CredentialAssertion, error) {
	if sessionID == "" || requestID == "" {
		return nil, ErrCeremony
	}
	gen := d.generation()
	if err := d.checkHalt(ctx); err != nil {
		return nil, err
	}
	reqs, err := d.pending(ctx)
	if err != nil {
		return nil, err
	}
	r, ok := find(reqs, requestID)
	if !ok || d.expired(r) {
		return nil, ErrAlreadyDone
	}
	// Nicht eindeutige Anfragen haben keinen Anzeige-Digest und scheitern gleich an der Stufe.
	if now, err := binding.ShownDigest(r); err == nil && now != shown {
		return nil, ErrChanged
	}
	if err := d.checkLevel(r, l); err != nil {
		return nil, err
	}
	if err := d.checkClaim(ctx, requestID); err != nil {
		return nil, err
	}
	digest, err := binding.Digest(r, l)
	if err != nil {
		return nil, err
	}
	return d.beginCeremony(ctx, gen, store.Ceremony{
		SessionID: sessionID, Kind: store.KindApprove, RequestID: requestID, Digest: digest, Level: string(l),
	})
}

// checkClaim meldet, ob für diese Anfrage schon ein Approve gesendet wurde. „gesendet“ ohne laufenden
// Aufruf heißt unklar (Absturz oder nicht abgeschlossen), nie erledigt.
func (d *Decider) checkClaim(ctx context.Context, requestID string) error {
	st, err := d.st.ClaimState(ctx, requestID)
	if err == nil && st == store.ClaimSent {
		if _, busy := d.inflight.Load(requestID); busy {
			return ErrAlreadyDone
		}
		// Der Aufruf kann seit dem ersten Lesen fertig geworden sein.
		st, err = d.st.ClaimState(ctx, requestID)
	}
	if err != nil || st == store.ClaimNone {
		return err
	}
	return claimError(st)
}

func claimError(st store.ClaimStatus) error {
	if st == store.ClaimDone {
		return ErrAlreadyDone
	}
	return ErrUnclear
}

// expired fängt nur Anfragen ab, die Airlock noch listet, obwohl ihre Zeit um ist.
func (d *Decider) expired(r airlock.Request) bool {
	return !r.ExpiresAt.IsZero() && !d.cfg.Now().Before(r.ExpiresAt)
}

func (d *Decider) beginCeremony(ctx context.Context, gen int, c store.Ceremony) (*protocol.CredentialAssertion, error) {
	rand.Read(c.Nonce[:])
	c.Challenge = binding.Challenge(c.Nonce, c.Digest)
	u, err := d.st.User(ctx)
	if err != nil {
		return nil, err
	}
	ca, _, err := d.wa.BeginLogin(u, webauthn.WithChallenge(c.Challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired),
		func(o *protocol.PublicKeyCredentialRequestOptions) error {
			o.Timeout = int(ceremonyTTL.Milliseconds())
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	d.gate.RLock()
	defer d.gate.RUnlock()
	now := d.cfg.Now()
	c.ExpiresAt = now.Add(ceremonyTTL)
	if err := d.st.PutCeremony(ctx, c, now); err != nil {
		if !errors.Is(err, store.ErrHaltState) {
			return nil, err
		}
		if c.Kind == store.KindResume {
			return nil, ErrAlreadyDone
		}
		return nil, ErrHalted
	}
	// Auch ein inzwischen aufgehobener Halt entwertet, was vor ihm begonnen wurde.
	if err := d.sameGeneration(gen); err != nil {
		return nil, err
	}
	return ca, nil
}

// finishCeremony prüft Frist, Challenge, Origin, RP-ID, UV und Signatur. Die Antwort wird ganz gelesen,
// bevor die Zeremonie verbraucht wird, sonst könnte ein langsamer Browser die Frist beliebig dehnen.
func (d *Decider) finishCeremony(ctx context.Context, sessionID string, k store.Kind, requestID string, body *http.Request) (store.Ceremony, int, error) {
	if body == nil || body.Body == nil {
		return store.Ceremony{}, 0, ErrCeremony
	}
	raw, err := io.ReadAll(io.LimitReader(body.Body, maxAssertion+1))
	if err != nil || len(raw) > maxAssertion {
		return store.Ceremony{}, 0, fmt.Errorf("%w: Antwort nicht lesbar", ErrCeremony)
	}
	// Vor dem Verbrauch merken: Ein früherer Halt hat die Zeremonie schon gelöscht, ein späterer
	// zählt weiter, auch wenn er bis zum Ende dieses Aufrufs wieder aufgehoben ist.
	gen := d.generation()
	c, err := d.st.TakeCeremony(ctx, sessionID, k, requestID)
	if errors.Is(err, store.ErrNotFound) {
		return c, gen, ErrCeremony
	}
	if err != nil {
		return c, gen, err
	}
	if err := d.inTime(c); err != nil {
		return c, gen, err
	}
	if subtle.ConstantTimeCompare(binding.Challenge(c.Nonce, c.Digest), c.Challenge) != 1 {
		return c, gen, ErrCeremony
	}
	return c, gen, d.verifyPasskey(ctx, c.Challenge, raw)
}

func (d *Decider) inTime(c store.Ceremony) error {
	if !d.cfg.Now().Before(c.ExpiresAt) {
		return fmt.Errorf("%w: abgelaufen", ErrCeremony)
	}
	return nil
}

func (d *Decider) generation() int {
	d.gate.RLock()
	defer d.gate.RUnlock()
	return d.haltGen
}

// sameGeneration verlangt, dass der Aufrufer gate hält.
func (d *Decider) sameGeneration(gen int) error {
	if d.haltGen != gen {
		return fmt.Errorf("%w: Notfall-Aus wurde zwischendurch ausgelöst", ErrCeremony)
	}
	return nil
}

func (d *Decider) verifyPasskey(ctx context.Context, challenge, raw []byte) error {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return fmt.Errorf("%w: Antwort nicht lesbar", ErrCeremony)
	}
	d.passkeys.Lock()
	defer d.passkeys.Unlock()
	u, err := d.st.User(ctx)
	if err != nil {
		return err
	}
	cred, err := d.wa.ValidateLogin(u, webauthn.SessionData{
		Challenge:        base64.RawURLEncoding.EncodeToString(challenge),
		RelyingPartyID:   d.wa.Config.RPID,
		UserID:           u.ID,
		UserVerification: protocol.VerificationRequired,
	}, parsed)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	// Dauerhaft 0 (iCloud) setzt die Warnung nicht. Ein rückläufiger Zähler heißt: womöglich kopiert.
	// Die Warnung wird nicht gespeichert, sonst wäre der echte Schlüssel für immer gesperrt.
	if cred.Authenticator.CloneWarning {
		return fmt.Errorf("%w: Zähler rückläufig", ErrCeremony)
	}
	return d.st.UpdatePasskey(ctx, *cred, d.cfg.Now())
}

func (d *Decider) Finish(ctx context.Context, sessionID, requestID string, body *http.Request) (airlock.Approved, error) {
	// Ein getrenntes Handy darf ab hier nichts mehr abbrechen, sonst wäre der Ausgang unklar.
	ctx = context.WithoutCancel(ctx)
	entry := store.LogEntry{RequestID: requestID, SessionID: sessionID}
	res, logged, err := d.finish(ctx, sessionID, requestID, body, &entry)
	if !logged {
		entry.Result = resultFor(err)
		d.record(ctx, entry)
	}
	return res, err
}

// finish füllt entry, sobald Angaben geprüft vorliegen. logged heißt: Der Anspruch führt das Protokoll.
func (d *Decider) finish(ctx context.Context, sessionID, requestID string, body *http.Request, entry *store.LogEntry) (res airlock.Approved, logged bool, err error) {
	none := airlock.Approved{}
	c, gen, err := d.finishCeremony(ctx, sessionID, store.KindApprove, requestID, body)
	entry.Level = c.Level
	if err != nil {
		// Halt verwirft Zeremonien; dann ist das Notfall-Aus der eigentliche Grund.
		if herr := d.checkHalt(ctx); errors.Is(herr, ErrHalted) {
			err = herr
		}
		return none, false, err
	}
	if err := d.checkHalt(ctx); err != nil {
		return none, false, err
	}
	pctx, cancel := context.WithTimeout(ctx, prepareTimeout)
	defer cancel()
	reqs, err := d.pending(pctx)
	if err != nil {
		return none, false, err
	}
	r, ok := find(reqs, requestID)
	if !ok {
		return none, false, ErrAlreadyDone
	}
	entry.Agent, entry.Tool, entry.AgentSession = r.AgentID, r.Tool, r.Session
	level := Level(c.Level)
	digest, err := binding.Digest(r, level)
	if err != nil || subtle.ConstantTimeCompare(digest[:], c.Digest[:]) != 1 {
		return none, false, ErrChanged
	}
	if d.expired(r) {
		return none, false, ErrAlreadyDone
	}
	if err := d.checkLevel(r, level); err != nil {
		return none, false, err
	}
	grant, err := grantFor(level)
	if err != nil {
		return none, false, err
	}
	if err := nodeWho(grant, r); err != nil {
		return none, false, err
	}
	return d.approveOnce(ctx, c, gen, reqs, r, grant, *entry)
}

func (d *Decider) approveOnce(ctx context.Context, c store.Ceremony, gen int, reqs []airlock.Request, r airlock.Request, g *airlock.Grant, entry store.LogEntry) (airlock.Approved, bool, error) {
	none := airlock.Approved{}
	d.gate.RLock()
	defer d.gate.RUnlock()
	if err := d.checkHalt(ctx); err != nil {
		return none, false, err
	}
	if err := d.sameGeneration(gen); err != nil {
		return none, false, err
	}
	// Vor dem Anspruch eintragen und erst nach dem Abschluss entfernen, siehe checkClaim.
	if _, busy := d.inflight.LoadOrStore(r.ID, struct{}{}); busy {
		return none, false, ErrAlreadyDone
	}
	defer d.inflight.Delete(r.ID)
	entry.Result = ResultSending
	ok, err := d.st.Claim(ctx, r.ID, d.clean(entry))
	if err != nil {
		return none, false, err
	}
	if !ok {
		// Läuft kein anderer Aufruf mehr, ist „gesendet“ ein Überbleibsel und damit unklar.
		st, err := d.st.ClaimState(ctx, r.ID)
		if err == nil {
			err = claimError(st)
		}
		return none, false, err
	}
	var res airlock.Approved
	status, also := store.ClaimNone, []store.LogEntry(nil)
	// Erst nach dem Anspruch, weil auch das Schreiben warten kann.
	if err = d.inTime(c); err == nil {
		res, status, err = d.send(ctx, r.ID, g)
	}
	entry.Result = resultFor(err)
	if err == nil {
		also = d.alsoApproved(reqs, r, res, entry)
		switch {
		case g != nil && g.Deny:
			entry.Result = ResultBlocked
			for i := range also {
				also[i].Result = ResultAlsoBlocked
			}
		case res.Incomplete:
			entry.Result = ResultIncomplete
		}
	}
	// Scheitert das, bleibt der Anspruch „gesendet“ und gilt später als unklar. Am Ergebnis für den
	// Benutzer ändert es nichts.
	if ferr := d.st.FinishClaim(ctx, r.ID, status, entry.Result, also...); ferr != nil {
		slog.Error("Freigabe nicht abgeschlossen vermerkt", "ergebnis", entry.Result, "err", ferr)
	}
	return res, true, err
}

// send ruft Airlock genau einmal auf und ordnet den Ausgang ein.
func (d *Decider) send(ctx context.Context, requestID string, g *airlock.Grant) (airlock.Approved, store.ClaimStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, approveTimeout)
	defer cancel()
	res, err := d.al.Approve(ctx, requestID, g)
	switch {
	case err == nil:
		return res, store.ClaimDone, nil
	case errors.Is(err, airlock.ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return airlock.Approved{}, store.ClaimUnclear, fmt.Errorf("%w: %w", ErrUnclear, err)
	case errors.Is(err, airlock.ErrGone):
		return airlock.Approved{}, store.ClaimDone, ErrAlreadyDone
	}
	// Airlock hat abgelehnt (z. B. keine Sitzung): Eine andere Stufe bleibt möglich.
	return airlock.Approved{}, store.ClaimNone, fmt.Errorf("decide: nicht freigegeben: %w", err)
}

// Recover gehört an den Start des Dienstes: Was beim letzten Ende noch unterwegs war, gilt als unklar.
func (d *Decider) Recover(ctx context.Context) error {
	// Die Sperre wartet laufende Approves ab, ein später Aufruf verfälscht also nichts.
	d.gate.Lock()
	defer d.gate.Unlock()
	n, err := d.st.RecoverClaims(ctx, ResultInterrupted)
	if n > 0 {
		slog.Warn("Freigaben mit unklarem Ausgang nach Unterbrechung", "anzahl", n)
	}
	return err
}

func (d *Decider) alsoApproved(reqs []airlock.Request, r airlock.Request, res airlock.Approved, main store.LogEntry) []store.LogEntry {
	var out []store.LogEntry
	for _, id := range res.IDs {
		if id == r.ID {
			continue
		}
		e := main
		e.RequestID, e.Result = id, ResultAlsoApproved
		// Nach dem Abruf neu eingetroffene Anfragen fehlen hier; ein Grant gilt nur für denselben
		// Agenten und dasselbe Werkzeug, also stimmen die Angaben der Hauptanfrage.
		if o, ok := find(reqs, id); ok {
			e.Agent, e.Tool = o.AgentID, o.Tool
		}
		out = append(out, d.clean(e))
	}
	return out
}

// Deny braucht keinen Passkey und geht auch bei Notfall-Aus.
func (d *Decider) Deny(ctx context.Context, sessionID, requestID string) error {
	if sessionID == "" || requestID == "" {
		return ErrCeremony
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), prepareTimeout)
	defer cancel()
	entry := store.LogEntry{RequestID: requestID, SessionID: sessionID}
	// Nur fürs Protokoll; ohne diese Angaben wird trotzdem abgelehnt.
	if reqs, err := d.al.Pending(ctx); err == nil {
		if r, ok := find(reqs, requestID); ok {
			entry.Agent, entry.Tool, entry.AgentSession = r.AgentID, r.Tool, r.Session
		}
	}
	err := d.al.Deny(ctx, requestID, "denied")
	switch {
	case err == nil:
		entry.Result = ResultDenied
	case errors.Is(err, airlock.ErrGone):
		err, entry.Result = ErrAlreadyDone, ResultDone
	case errors.Is(err, airlock.ErrUnavailable):
		entry.Result = ResultDenyUnclear
	default:
		entry.Result = ResultFailed
	}
	d.record(context.WithoutCancel(ctx), entry)
	return err
}

// Halt sperrt zuerst, dann lehnt es Offenes ab und widerruft Grants. Auch bei einem Fehler bleibt
// die Sperre; ein weiterer Aufruf holt das Versäumte nach.
func (d *Decider) Halt(ctx context.Context, sessionID string) error {
	ctx = context.WithoutCancel(ctx)
	d.gate.Lock()
	d.haltGen++
	d.halted.Store(true)
	serr := d.st.SetHalted(ctx, true)
	d.gate.Unlock()
	if serr != nil {
		serr = fmt.Errorf("decide: Notfall-Aus gilt nur bis zum Neustart: %w", serr)
	}

	var derr, gerr error
	var denied []store.LogEntry
	var wg sync.WaitGroup
	wg.Go(func() { denied, derr = d.denyAll(ctx, sessionID) })
	wg.Go(func() {
		var lifted bool
		if _, lifted, gerr = d.revokeAll(ctx); lifted {
			gerr = errors.Join(gerr, ErrHaltLifted)
		}
	})
	wg.Wait()
	err := errors.Join(serr, derr, gerr)
	entry := store.LogEntry{SessionID: sessionID, Result: ResultHalt}
	if err != nil {
		entry.Result = ResultHaltIncomplete
	}
	d.record(ctx, append([]store.LogEntry{entry}, denied...)...)
	return err
}

// whileHalted führt einen einzelnen Airlock-Aufruf nur bei aktivem Notfall-Aus aus. Aufheben wartet
// so lange, darum trifft kein verspäteter Aufruf Anfragen oder Grants aus der Zeit danach. Je Aufruf
// statt im Ganzen, damit ein Halt nicht auf eine lange Liste wartet.
func (d *Decider) whileHalted(ctx context.Context, fn func() error) (bool, error) {
	d.gate.RLock()
	defer d.gate.RUnlock()
	if h, err := d.Halted(ctx); err != nil || !h {
		return false, err
	}
	return true, fn()
}

func (d *Decider) denyAll(ctx context.Context, sessionID string) ([]store.LogEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, haltTimeout)
	defer cancel()
	var reqs []airlock.Request
	active, err := d.whileHalted(ctx, func() (err error) { reqs, err = d.pending(ctx); return })
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, ErrHaltLifted
	}
	var errs []error
	var log []store.LogEntry
	for _, r := range reqs {
		e := store.LogEntry{RequestID: r.ID, Agent: r.AgentID, Tool: r.Tool, AgentSession: r.Session, SessionID: sessionID, Result: ResultHaltDenied}
		active, err := d.whileHalted(ctx, func() error { return d.al.Deny(ctx, r.ID, "emergency stop") })
		switch {
		case errors.Is(err, airlock.ErrGone):
			continue
		case err != nil:
			errs = append(errs, fmt.Errorf("decide: Ablehnen: %w", err))
			e.Result = ResultDenyUnclear
		case !active:
			return log, errors.Join(append(errs, ErrHaltLifted)...)
		}
		log = append(log, e)
	}
	return log, errors.Join(errs...)
}

// revokeAll widerruft alle Grants, solange das Notfall-Aus aktiv ist. lifted heißt: Es war oder wurde
// aufgehoben, bevor alles widerrufen war.
func (d *Decider) revokeAll(ctx context.Context) (n int, lifted bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, haltTimeout)
	defer cancel()
	var ids []string
	active, err := d.whileHalted(ctx, func() (err error) { ids, err = d.al.Grants(ctx); return })
	if err != nil {
		return 0, false, fmt.Errorf("decide: Zeitfreigaben lesen: %w", err)
	}
	if !active {
		return 0, true, nil
	}
	var errs []error
	for _, id := range ids {
		active, err := d.whileHalted(ctx, func() error { return d.al.RevokeGrant(ctx, id) })
		switch {
		case errors.Is(err, airlock.ErrGone):
		case err != nil:
			errs = append(errs, fmt.Errorf("decide: Zeitfreigabe widerrufen: %w", err))
		case !active:
			return n, true, errors.Join(errs...)
		default:
			n++
		}
	}
	return n, false, errors.Join(errs...)
}

// SweepHalted fängt Grants ab, die Airlock erst nach dem Halt angelegt hat (verspätetes Approve).
// Ohne Notfall-Aus tut es nichts.
func (d *Decider) SweepHalted(ctx context.Context) error {
	n, _, err := d.revokeAll(ctx)
	if n > 0 {
		d.record(context.WithoutCancel(ctx), store.LogEntry{Result: ResultSwept})
	}
	return err
}

// BeginResume liefert ErrAlreadyDone, wenn kein Notfall-Aus aktiv ist.
func (d *Decider) BeginResume(ctx context.Context, sessionID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindResume, Digest: binding.ResumeDigest(),
	})
}

func (d *Decider) FinishResume(ctx context.Context, sessionID string, body *http.Request) error {
	ctx = context.WithoutCancel(ctx)
	err := d.finishResume(ctx, sessionID, body)
	entry := store.LogEntry{SessionID: sessionID, Result: ResultResumed}
	if err != nil {
		entry.Result = resultFor(err)
	}
	d.record(ctx, entry)
	return err
}

func (d *Decider) finishResume(ctx context.Context, sessionID string, body *http.Request) error {
	c, gen, err := d.finishCeremony(ctx, sessionID, store.KindResume, "", body)
	if err != nil {
		return err
	}
	if c.Digest != binding.ResumeDigest() {
		return ErrCeremony
	}
	d.gate.Lock()
	defer d.gate.Unlock()
	if err := d.sameGeneration(gen); err != nil {
		return err
	}
	if err := d.inTime(c); err != nil {
		return err
	}
	if err := d.st.SetHalted(ctx, false); err != nil {
		return err
	}
	d.halted.Store(false)
	return nil
}

// BeginAddPasskey und FinishAddPasskey verlangen einen vorhandenen Passkey, bevor Warden einen Code für
// einen weiteren ausgibt. Eine gestohlene offene Sitzung allein reicht also nicht.
func (d *Decider) BeginAddPasskey(ctx context.Context, sessionID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindAddPasskey, Digest: binding.AddPasskeyDigest(),
	})
}

// FinishAddPasskey ruft issue nur nach gültiger Prüfung auf, und nie während eines Notfall-Aus.
func (d *Decider) FinishAddPasskey(ctx context.Context, sessionID string, body *http.Request, issue func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	err := d.finishAddPasskey(ctx, sessionID, body, issue)
	entry := store.LogEntry{SessionID: sessionID, Result: ResultPasskeyCode}
	if err != nil {
		entry.Result = resultFor(err)
	}
	d.record(ctx, entry)
	return err
}

func (d *Decider) finishAddPasskey(ctx context.Context, sessionID string, body *http.Request, issue func(context.Context) error) error {
	c, gen, err := d.finishCeremony(ctx, sessionID, store.KindAddPasskey, "", body)
	if err != nil {
		return err
	}
	if c.Digest != binding.AddPasskeyDigest() {
		return ErrCeremony
	}
	d.gate.RLock()
	defer d.gate.RUnlock()
	if err := d.sameGeneration(gen); err != nil {
		return err
	}
	if err := d.inTime(c); err != nil {
		return err
	}
	return issue(ctx)
}

func resultFor(err error) string {
	switch {
	case err == nil:
		return ResultApproved
	case errors.Is(err, ErrUnclear):
		return ResultUnclear
	case errors.Is(err, ErrAlreadyDone):
		return ResultDone
	case errors.Is(err, ErrChanged):
		return ResultChanged
	case errors.Is(err, ErrHalted):
		return ResultHalted
	case errors.Is(err, ErrLevel):
		return ResultLevel
	case errors.Is(err, ErrCeremony):
		return ResultCeremony
	}
	return ResultFailed
}

func (d *Decider) record(ctx context.Context, es ...store.LogEntry) {
	for i := range es {
		es[i] = d.clean(es[i])
	}
	if err := d.st.AppendLog(ctx, es...); err != nil {
		slog.Error("Protokoll nicht geschrieben", "ergebnis", es[0].Result, "err", err)
	}
}

func (d *Decider) clean(e store.LogEntry) store.LogEntry {
	e.At = d.cfg.Now()
	e.RequestID, e.Agent, e.Tool = short(e.RequestID), short(e.Agent), short(e.Tool)
	return e
}

// short: Werkzeugnamen kommen bei offenen Regeln roh vom Agenten und können beliebig lang sein.
func short(s string) string {
	if utf8.RuneCountInString(s) <= 200 {
		return s
	}
	return string([]rune(s)[:200]) + "…"
}
