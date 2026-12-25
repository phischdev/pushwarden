// Package airlock spricht mit Airlocks Management-API (v0.4.1).
package airlock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

var (
	// ErrGone: Anfrage oder Freigabe gibt es nicht (mehr), z. B. abgelaufen oder anderswo entschieden.
	ErrGone = errors.New("airlock: nicht mehr vorhanden")
	// ErrUnavailable: Airlock antwortet nicht oder fehlerhaft. Bei Approve ist offen, ob die
	// Freigabe angekommen ist; der Aufrufer muss dann über Pending nachsehen, nie neu senden.
	ErrUnavailable = errors.New("airlock: nicht erreichbar")
	// ErrNoSession: die Anfrage hat keine Sitzung, an die sich eine session_only-Freigabe binden ließe.
	ErrNoSession = errors.New("airlock: Anfrage ohne Sitzung")
	// ErrScopeUnsupported: Airlock lehnt den Freigabe-Umfang ab (0.4.1 kennt "call" nicht, Issue 222).
	ErrScopeUnsupported = errors.New("airlock: Freigabe-Umfang nicht unterstützt")
)

// Variablen statt Konstanten, damit Tests nicht 5 s oder 16 MiB aufwenden müssen.
var (
	requestTimeout = 5 * time.Second
	maxBody        = int64(16 << 20)
	// Die Liste offener Anfragen darf größer sein als alle anderen Antworten.
	maxPendingBody = int64(64 << 20)
)

type Request struct {
	ID, AgentID, Tool, Reason, Kind, Mode, Tier, Provider string
	// EscalationReason und Note sind Anzeigetexte; Note kommt aus context.note.
	EscalationReason, Note string
	// Args bleibt roh, damit keine Zahl durch float64 verfälscht wird.
	Args                 json.RawMessage
	Escalated            bool
	CreatedAt, ExpiresAt time.Time
	// Session: die Sitzung, wie der Agent sie mitschickt (behauptet, nur Anzeige; Airlock-Patch
	// session-in-request). Leer, wenn der Agent keine schickt.
	Session string
	// SessionID: wie Airlock die Sitzung in Regeln nennt (Who „session“). Leer ohne Sitzung.
	SessionID string
	// Aufrufkette (Patch call-chain, von Airlock geprüft, gibt keine Rechte): TraceID gleich wie im Log; CausedBy die
	// RequestID des Auslösers und Chain die Aufrufe davor, der erste zuerst. Leer, wenn die Anfrage niemand ausgelöst hat.
	TraceID, CausedBy string
	Chain             []Step
	// Nodes: die Knoten des Werkzeugbaums über dem Werkzeug, breit zuerst („firetv“, „firetv:elevated“). Leer ohne
	// tool_groups; dann bleibt nur das Werkzeug selbst.
	Nodes []string
	// Path: das Werkzeug zum Anzeigen, „firetv:elevated:install-apk“. Leer ohne tool_groups.
	Path string
	// Includes: je Knoten aus Nodes, was eine Freigabe dort über includes zusätzlich einschließt („firetv:read“).
	Includes map[string][]string
	// Groups: Gruppen, zu denen der Client gehört, größte zuerst. Nur gefüllt, wenn OneByOne gilt.
	Groups []string
	// ExactOnly: Airlock nimmt hier nur eine Freigabe für genau diesen Aufruf an.
	ExactOnly bool
}

// OneByOne: Freigeben lässt sich nur genau dieser Aufruf. Für Logins gilt das auch, wenn ein älteres Airlock es nicht sagt.
func (r Request) OneByOne() bool { return r.ExactOnly || IsLogin(r.Tool) }

// Step: ein Aufruf in der Kette vor einer Anfrage. Tool ist der Rohname, Path wie Request.Path.
type Step struct {
	Agent string `json:"agent"`
	Tool  string `json:"tool"`
	Path  string `json:"-"`
}

// Display: der Pfad, sonst der Rohname.
func (r Request) Display() string {
	if r.Path != "" {
		return r.Path
	}
	return r.Tool
}

// Grant: Freigabe oder, mit Deny, Sperre (Airlock-Patch deny-grants). Node nur bei Scope "node".
type Grant struct {
	Scope       string `json:"scope"`
	Node        string `json:"node,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
	SessionOnly bool   `json:"session_only,omitempty"`
	Deny        bool   `json:"-"`
	// Who: Gruppe oder alle statt nur des Clients (Kind „group“ oder „everyone“). Nur mit Scope "call"; Airlock legt
	// dann eine Regel über Listen an und entscheidet die Anfrage im selben Schritt.
	Who Node `json:"-"`
}

type Approved struct {
	IDs     []string
	GrantID string
	// Incomplete: Freigabe gilt (2xx), aber die Antwort war unlesbar oder ohne grant.id,
	// obwohl ein Grant verlangt war. Der Aufrufer soll das protokollieren.
	Incomplete bool
}

type Client struct {
	base   string
	secret string
	hc     *http.Client

	// receipts: Airlock nennt im Audit-Log, was ein Login gedeckt hat (covered_by).
	receipts atomic.Bool
	// chains: Airlock nennt im Audit-Log die Aufrufkette (caused_by, trace_id).
	chains atomic.Bool

	policyMu    sync.Mutex
	policyAt    time.Time
	policyTried time.Time
	policy      Policy
}

// errTooLarge ist auch ErrUnavailable; nur das Audit-Log fragt dann noch einmal nach weniger.
var errTooLarge = fmt.Errorf("%w: Antwort zu groß", ErrUnavailable)

func New(baseURL, secret string, hc *http.Client) *Client {
	var cp http.Client
	if hc != nil {
		cp = *hc
	}
	// Weiterleitungen würden den Bearer-Header mitnehmen.
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: strings.TrimRight(baseURL, "/"), secret: secret, hc: &cp}
}

// do sendet genau eine Anfrage. Fehlertexte enthalten weder URL noch Geheimnis.
func (c *Client) do(ctx context.Context, method, path string, body []byte, limit int64) (int, []byte, error) {
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(rctx, method, c.base+path, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: ungültige Adresse", ErrUnavailable)
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, nil, fmt.Errorf("%w: Zeitüberschreitung", ErrUnavailable)
		}
		return 0, nil, fmt.Errorf("%w: Verbindung fehlgeschlagen", ErrUnavailable)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, fmt.Errorf("%w: Antwort unvollständig", ErrUnavailable)
	}
	if int64(len(data)) > limit {
		return 0, nil, errTooLarge
	}
	return resp.StatusCode, data, nil
}

// check bildet Statuscodes auf Fehler ab; nil bei 2xx. 400 behandelt der Aufrufer vorher.
func (c *Client) check(status int, data []byte, goneOn404 bool) error {
	switch {
	case status >= 200 && status < 300:
		return nil
	case goneOn404 && (status == 404 || status == 409 || status == 410):
		return ErrGone
	case status == 400:
		return fmt.Errorf("airlock: Anfrage abgelehnt: %s", c.message(data))
	default:
		return fmt.Errorf("%w: HTTP %d", ErrUnavailable, status)
	}
}

// message liest Airlocks Fehlertext, gekürzt und ohne Geheimnis.
func (c *Client) message(data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	msg := string(data)
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	if c.secret != "" {
		msg = strings.ReplaceAll(msg, c.secret, "***")
	}
	if utf8.RuneCountInString(msg) > 200 {
		msg = string([]rune(msg)[:200]) + "…"
	}
	return fmt.Sprintf("%q", msg)
}

// unsure: Bricht der Aufrufer ab, kann die Entscheidung schon unterwegs sein. Das gilt wie ein
// Verbindungsfehler (ErrUnavailable), der Kontextfehler bleibt zusätzlich erkennbar.
func unsure(ctx context.Context, err error) error {
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) && !errors.Is(err, ErrUnavailable) {
		return fmt.Errorf("%w: abgebrochen: %w", ErrUnavailable, err)
	}
	return err
}

func escID(id string) (string, error) {
	if id == "" {
		return "", errors.New("airlock: leere ID")
	}
	return url.PathEscape(id), nil
}

type wirePending struct {
	ID      string          `json:"id"`
	AgentID string          `json:"agentId"`
	Tool    string          `json:"tool"`
	Args    json.RawMessage `json:"args"`
	Context *struct {
		Reason string `json:"reason"`
		Note   string `json:"note"`
	} `json:"context"`
	Kind             string `json:"kind"`
	Mode             string `json:"mode"`
	Tier             string `json:"tier"`
	Provider         string `json:"provider"`
	Escalated        bool   `json:"escalated"`
	EscalationReason string `json:"escalationReason"`
	CreatedAt        string `json:"createdAt"`
	ExpiresAt        string `json:"expiresAt"`
	Session          string `json:"session"`
	SessionID        string `json:"sessionId"`
	TraceID          string `json:"trace_id"`
	CausedBy         string `json:"caused_by"`
	CausedByPath     []Step `json:"caused_by_path"`
	ExactOnly        bool   `json:"exactOnly"`
	// "code" fehlt absichtlich: Warden liest den Freigabe-Code nie.
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func (c *Client) Pending(ctx context.Context) ([]Request, error) {
	status, data, err := c.do(ctx, http.MethodGet, "/hitl/pending", nil, maxPendingBody)
	if err != nil {
		return nil, err
	}
	if err := c.check(status, data, false); err != nil {
		return nil, err
	}
	var raw []wirePending
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: Antwort nicht lesbar", ErrUnavailable)
	}
	out := make([]Request, 0, len(raw))
	for _, w := range raw {
		if w.ID == "" { // ohne ID lässt sich nichts entscheiden
			continue
		}
		r := Request{
			ID: w.ID, AgentID: w.AgentID, Tool: w.Tool, Kind: w.Kind, Mode: w.Mode,
			Tier: w.Tier, Provider: w.Provider, Args: w.Args, Escalated: w.Escalated,
			EscalationReason: w.EscalationReason,
			CreatedAt:        parseTime(w.CreatedAt), ExpiresAt: parseTime(w.ExpiresAt),
		}
		if w.Context != nil {
			r.Reason, r.Note = w.Context.Reason, w.Context.Note
		}
		r.Session, r.SessionID, r.ExactOnly = w.Session, w.SessionID, w.ExactOnly
		r.TraceID, r.CausedBy, r.Chain = w.TraceID, w.CausedBy, w.CausedByPath
		out = append(out, r)
	}
	c.addPolicy(ctx, out)
	return out, nil
}

// Approve sendet die Freigabe genau einmal und wiederholt sie nie.
func (c *Client) Approve(ctx context.Context, id string, g *Grant) (Approved, error) {
	eid, err := escID(id)
	if err != nil {
		return Approved{}, err
	}
	var body []byte
	path := "/hitl/approve/"
	if g != nil {
		if g.Scope != "call" && g.Scope != "tool" && g.Scope != "node" {
			return Approved{}, fmt.Errorf("airlock: Umfang %q nicht erlaubt", g.Scope)
		}
		// "|" trennt in Wardens Stufen die Achsen; ein Knoten damit wäre nicht eindeutig.
		if (g.Scope == "node") != (g.Node != "") || strings.Contains(g.Node, "|") {
			return Approved{}, errors.New("airlock: Knoten passt nicht zum Umfang")
		}
		// Knoten kennt Airlock nur in Regeln über Listen (POST /hitl/rules), nicht an der Anfrage.
		if g.Scope == "node" && g.Who.Kind == "" {
			return Approved{}, errors.New("airlock: Knoten ohne Who")
		}
		if g.DurationMS <= 0 {
			return Approved{}, errors.New("airlock: Dauer fehlt")
		}
		if g.Who.Kind != "" {
			return c.approveRule(ctx, id, *g)
		}
		if g.Deny {
			// Sperre: Airlock lehnt die Anfrage ab und legt die Sperre an (Patch deny-grants).
			path = "/hitl/deny/"
			body, _ = json.Marshal(struct {
				Reason string `json:"reason"`
				Grant  *Grant `json:"grant"`
			}{"blocked", g})
		} else {
			body, _ = json.Marshal(struct {
				Grant *Grant `json:"grant"`
			}{g})
		}
	}
	status, data, err := c.do(ctx, http.MethodPost, path+eid, body, maxBody)
	if err != nil {
		return Approved{}, unsure(ctx, err)
	}
	if status == 400 {
		low := strings.ToLower(string(data))
		switch {
		case strings.Contains(low, "no session"):
			return Approved{}, ErrNoSession
		case strings.Contains(low, "scope"):
			return Approved{}, ErrScopeUnsupported
		}
	}
	if err := c.check(status, data, true); err != nil {
		return Approved{}, err
	}
	return approvedFrom(data, id, g), nil
}

// approvedFrom: 2xx heißt freigegeben, auch wenn die Antwort nicht lesbar ist.
func approvedFrom(data []byte, id string, g *Grant) Approved {
	type made struct {
		ID string `json:"id"`
	}
	var resp struct {
		Approved []string `json:"approved"`
		Denied   []string `json:"denied"`
		Grant    *made    `json:"grant"`
		Rule     *made    `json:"rule"` // aus /hitl/rules
	}
	res := Approved{}
	if json.Unmarshal(data, &resp) == nil {
		res.IDs = resp.Approved
		if g != nil && g.Deny {
			res.IDs = resp.Denied
		}
		if resp.Grant == nil {
			resp.Grant = resp.Rule
		}
		if resp.Grant != nil {
			res.GrantID = resp.Grant.ID
		}
		res.Incomplete = g != nil && res.GrantID == ""
	} else {
		res.Incomplete = g != nil
	}
	if len(res.IDs) == 0 {
		res.IDs = []string{id}
	}
	return res
}

func (c *Client) Deny(ctx context.Context, id, reason string) error {
	eid, err := escID(id)
	if err != nil {
		return err
	}
	var body []byte
	if reason != "" {
		body, _ = json.Marshal(struct {
			Reason string `json:"reason"`
		}{reason})
	}
	status, data, err := c.do(ctx, http.MethodPost, "/hitl/deny/"+eid, body, maxBody)
	if err != nil {
		return unsure(ctx, err)
	}
	return c.check(status, data, true)
}

func (c *Client) Grants(ctx context.Context) ([]string, error) {
	status, data, err := c.do(ctx, http.MethodGet, "/hitl/grants", nil, maxBody)
	if err != nil {
		return nil, err
	}
	if err := c.check(status, data, false); err != nil {
		return nil, err
	}
	var resp struct {
		Grants []struct {
			ID     string `json:"id"`
			Effect string `json:"effect"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("%w: Antwort nicht lesbar", ErrUnavailable)
	}
	ids := make([]string, 0, len(resp.Grants))
	for _, g := range resp.Grants {
		// Nur Freigaben: Das Notfall-Aus widerruft sie alle, Sperren müssen dabei bleiben.
		if g.ID != "" && g.Effect != "deny" {
			ids = append(ids, g.ID)
		}
	}
	return ids, nil
}

func (c *Client) RevokeGrant(ctx context.Context, id string) error {
	eid, err := escID(id)
	if err != nil {
		return err
	}
	status, data, err := c.do(ctx, http.MethodDelete, "/hitl/grants/"+eid, nil, maxBody)
	if err != nil {
		return err
	}
	return c.check(status, data, true)
}
