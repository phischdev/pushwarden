package airlock

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AuditRow is one line of Airlock's audit log. Airlock writes several lines per call (received, dispatched,
// success …), joined by RequestID. Calls that pass without a question are there too, which is why Warden's log
// page reads from here.
type AuditRow struct {
	ID         int64
	At         time.Time
	AgentID    string
	Tool       string
	Result     string
	RequestID  string
	DurationMS int64
	// Reason: _airlock.reason from the arguments, otherwise empty.
	Reason string
	// Args: the arguments as Airlock logs them, with its redactions. Empty if there are none or they are not
	// valid JSON.
	Args json.RawMessage
	// Approval: ID of the approval request (line hitl_pending). Warden stores the user's decision under it.
	Approval string
	// Login: which login, if this is one.
	Login Login
	// CoveredBy: RequestID of the login whose receipt covered this call. Checked by Airlock.
	CoveredBy string
	// Path: the tool for display (see Request.Path), otherwise empty.
	Path string
	// CausedBy: RequestID of the call that started this one (call chain, checked by Airlock). TraceID: the same
	// for the whole chain. Neither grants any rights; they only order the display.
	CausedBy, TraceID string
}

// Display returns the path, or the raw name if there is none.
func (r AuditRow) Display() string {
	if r.Path != "" {
		return r.Path
	}
	return r.Tool
}

// maxAuditBody limits memory: the container has only 128 MB.
const maxAuditBody = 4 << 20

// AuditNewest as the limit means: from the very top. Larger numbers are not exact in Airlock (JavaScript).
const AuditNewest = 1<<53 - 1

// auditCalls is how many RequestIDs Airlock accepts at once.
const auditCalls = 200

// AuditPage reads at most limit lines with an ID smaller than before, newest first. end means: nothing comes before
// them. If the lines are too large together (long arguments), it reads fewer at once instead of failing.
func (c *Client) AuditPage(ctx context.Context, before int64, limit int) (rows []AuditRow, end bool, err error) {
	for {
		rows, err = c.audit(ctx, url.Values{"before": {strconv.FormatInt(before, 10)}, "limit": {strconv.Itoa(limit)}}, limit <= 1)
		if !errors.Is(err, errTooLarge) || limit <= 1 {
			return rows, err == nil && len(rows) < limit, err
		}
		limit /= 2
	}
}

// LastCall returns when the client last called. Zero if the log has nothing from it.
func (c *Client) LastCall(ctx context.Context, agent string) (time.Time, error) {
	rows, err := c.audit(ctx, url.Values{"agent": {agent}, "before": {strconv.FormatInt(AuditNewest, 10)}, "limit": {"1"}}, true)
	if err != nil || len(rows) == 0 {
		return time.Time{}, err
	}
	return rows[0].At.UTC(), nil
}

// AuditCalls reads all lines of these calls, wherever they are in the log.
func (c *Client) AuditCalls(ctx context.Context, ids []string) ([]AuditRow, error) {
	return c.auditBy(ctx, "request_id", ids)
}

// AuditCaused reads the lines of the calls that these calls started (one step). Without the call-chain patch it
// returns nothing: Airlock would ignore the filter and send the whole log.
func (c *Client) AuditCaused(ctx context.Context, ids []string) ([]AuditRow, error) {
	if !c.chains.Load() {
		return nil, nil
	}
	return c.auditBy(ctx, "caused_by", ids)
}

// AuditCovered reads the lines these logins covered. An Airlock without the receipt patch would ignore the
// filter and send the whole log. Its lines lack the field, so Warden does not ask.
func (c *Client) AuditCovered(ctx context.Context, ids []string) ([]AuditRow, error) {
	if !c.receipts.Load() {
		return nil, nil
	}
	return c.auditBy(ctx, "covered_by", ids)
}

func (c *Client) auditBy(ctx context.Context, field string, ids []string) ([]AuditRow, error) {
	var out []AuditRow
	for part := range slices.Chunk(ids, auditCalls) {
		rows, err := c.audit(ctx, url.Values{field: {strings.Join(part, ",")}, "limit": {"10000"}}, len(part) == 1)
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

// audit: smallest means that the caller cannot ask for less. Then the answer may be as large as any other, otherwise
// one call with very long arguments would block the log for good.
func (c *Client) audit(ctx context.Context, q url.Values, smallest bool) ([]AuditRow, error) {
	limit := int64(maxAuditBody)
	if smallest {
		limit = max(limit, maxBody)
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
		CoveredBy  json.RawMessage `json:"covered_by"` // missing without the receipt patch, otherwise text or null
		CausedBy   json.RawMessage `json:"caused_by"`  // missing without the call-chain patch, otherwise text or null
		TraceID    json.RawMessage `json:"trace_id"`
	}
	if err := c.getJSON(ctx, "/audit?"+q.Encode(), limit, &rows); err != nil {
		return nil, err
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

// Airlock writes milliseconds (2026-12-16T02:13:16.379Z); RFC3339Nano reads both.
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
