package airlock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AuditRow: eine Zeile aus Airlocks Audit-Log. Airlock schreibt je Aufruf mehrere Zeilen
// (received, dispatched, success …), verbunden über RequestID. Auch Aufrufe, die ohne Frage
// durchgehen, stehen dort; darum kommt der Log-Reiter in Warden von hier.
type AuditRow struct {
	ID         int64
	At         time.Time
	AgentID    string
	Tool       string
	Result     string
	RequestID  string
	DurationMS int64
	// Reason: _airlock.reason aus den Argumenten, sonst leer.
	Reason string
	// Args: die Argumente, wie Airlock sie protokolliert (geschwärzt, was Airlock schwärzt). Leer, wenn keine oder
	// kein gültiges JSON.
	Args json.RawMessage
	// Approval: ID der Freigabe-Anfrage (Zeile hitl_pending). Unter ihr hat Warden die Entscheidung des Nutzers gespeichert.
	Approval string
	// Login: bei einem Login, welcher. Andere Argumente verlassen den Client nicht.
	Login Login
	// CoveredBy: RequestID des Logins, dessen Beleg diesen Aufruf gedeckt hat. Von Airlock geprüft.
	CoveredBy string
	// Path: das Werkzeug zum Anzeigen (siehe Request.Path), sonst leer.
	Path string
	// CausedBy: RequestID des Aufrufs, der diesen ausgelöst hat (Aufrufkette, von Airlock geprüft). TraceID: gleich für
	// die ganze Kette. Beide geben keine Rechte, sie ordnen nur die Anzeige.
	CausedBy, TraceID string
}

// Display: der Pfad, sonst der Rohname.
func (r AuditRow) Display() string {
	if r.Path != "" {
		return r.Path
	}
	return r.Tool
}

// maxAuditBody begrenzt den Speicher: Der Container hat nur 128 MB.
const maxAuditBody = 4 << 20

// AuditNewest als Grenze heißt: von ganz oben. Größer wird eine Zahl in Airlock (JavaScript) nicht genau.
const AuditNewest = 1<<53 - 1

// auditCalls: so viele RequestIDs nimmt Airlock auf einmal.
const auditCalls = 200

// AuditPage liest höchstens limit Zeilen mit kleinerer ID als before, neueste zuerst. end heißt: Davor kommt nichts
// mehr. Sind die Zeilen zusammen zu groß (lange Argumente), liest es weniger auf einmal, statt ganz auszufallen.
func (c *Client) AuditPage(ctx context.Context, before int64, limit int) (rows []AuditRow, end bool, err error) {
	for {
		rows, err = c.audit(ctx, url.Values{"before": {strconv.FormatInt(before, 10)}, "limit": {strconv.Itoa(limit)}})
		if !errors.Is(err, errTooLarge) || limit <= 10 {
			return rows, err == nil && len(rows) < limit, err
		}
		limit /= 2
	}
}

// LastCall: wann der Client sich zuletzt gemeldet hat. Null, wenn im Log nichts von ihm steht.
func (c *Client) LastCall(ctx context.Context, agent string) (time.Time, error) {
	rows, err := c.audit(ctx, url.Values{"agent": {agent}, "before": {strconv.FormatInt(AuditNewest, 10)}, "limit": {"1"}})
	if err != nil || len(rows) == 0 {
		return time.Time{}, err
	}
	return rows[0].At.UTC(), nil
}

// AuditCalls liest alle Zeilen dieser Aufrufe, wo auch immer sie im Log stehen.
func (c *Client) AuditCalls(ctx context.Context, ids []string) ([]AuditRow, error) {
	return c.auditBy(ctx, "request_id", ids)
}

// AuditCaused liest die Zeilen der Aufrufe, die diese ausgelöst haben (eine Stufe). Ohne den Patch call-chain nichts:
// Airlock überginge den Filter und schickte das ganze Log.
func (c *Client) AuditCaused(ctx context.Context, ids []string) ([]AuditRow, error) {
	if !c.chains.Load() {
		return nil, nil
	}
	return c.auditBy(ctx, "caused_by", ids)
}

// AuditCovered liest die Zeilen, die von diesen Logins gedeckt waren. Ein Airlock ohne den Beleg-Patch überginge den
// Filter und schickte das ganze Log; dort fehlt das Feld in den Zeilen, dann fragt Warden nicht.
func (c *Client) AuditCovered(ctx context.Context, ids []string) ([]AuditRow, error) {
	if !c.receipts.Load() {
		return nil, nil
	}
	return c.auditBy(ctx, "covered_by", ids)
}

func (c *Client) auditBy(ctx context.Context, field string, ids []string) ([]AuditRow, error) {
	var out []AuditRow
	for part := range slices.Chunk(ids, auditCalls) {
		rows, err := c.audit(ctx, url.Values{field: {strings.Join(part, ",")}, "limit": {"10000"}})
		if errors.Is(err, errTooLarge) && len(part) > 1 {
			half := len(part) / 2
			if rows, err = c.auditBy(ctx, field, part[:half]); err == nil {
				var rest []AuditRow
				rest, err = c.auditBy(ctx, field, part[half:])
				rows = append(rows, rest...)
			}
		}
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

func (c *Client) audit(ctx context.Context, q url.Values) ([]AuditRow, error) {
	status, data, err := c.do(ctx, http.MethodGet, "/audit?"+q.Encode(), nil, maxAuditBody)
	if err != nil {
		return nil, err
	}
	if err := c.check(status, data, false); err != nil {
		return nil, err
	}
	var rows []struct {
		ID         int64           `json:"id"`
		TS         string          `json:"ts"`
		AgentID    string          `json:"agent_id"`
		Tool       string          `json:"tool"`
		Args       string          `json:"args"`
		Result     string          `json:"result"`
		DurationMS *int64          `json:"duration_ms"`
		RequestID  string          `json:"request_id"`
		HitlCode   string          `json:"hitl_code"`
		CoveredBy  json.RawMessage `json:"covered_by"` // fehlt ohne den Beleg-Patch, sonst Text oder null
		CausedBy   json.RawMessage `json:"caused_by"`  // fehlt ohne den Patch call-chain, sonst Text oder null
		TraceID    json.RawMessage `json:"trace_id"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("%w: Antwort nicht lesbar", ErrUnavailable)
	}
	p, _ := c.cachedPolicy(ctx)
	out := make([]AuditRow, 0, len(rows))
	for _, r := range rows {
		row := AuditRow{ID: r.ID, At: parseAuditTime(r.TS), AgentID: r.AgentID, Tool: r.Tool, Result: r.Result,
			RequestID: r.RequestID, Reason: auditReason(r.Args), Approval: r.HitlCode}
		if r.Args != "" && json.Valid([]byte(r.Args)) {
			row.Args = json.RawMessage(r.Args)
		}
		if r.CoveredBy != nil {
			c.receipts.Store(true)
			_ = json.Unmarshal(r.CoveredBy, &row.CoveredBy)
		}
		if r.CausedBy != nil {
			c.chains.Store(true)
			_ = json.Unmarshal(r.CausedBy, &row.CausedBy)
			_ = json.Unmarshal(r.TraceID, &row.TraceID)
		}
		row.Login, _ = LoginOf(r.Tool, json.RawMessage(r.Args))
		if t, ok := p.Tool(r.Tool); ok {
			row.Path = t.Path
		}
		if r.DurationMS != nil {
			row.DurationMS = *r.DurationMS
		}
		out = append(out, row)
	}
	return out, nil
}

// Airlock schreibt Millisekunden (2026-12-16T02:13:16.379Z); RFC3339Nano liest beides.
func parseAuditTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func auditReason(args string) string {
	var a struct {
		Airlock struct {
			Reason string `json:"reason"`
		} `json:"_airlock"`
	}
	if json.Unmarshal([]byte(args), &a) != nil {
		return ""
	}
	return a.Airlock.Reason
}
