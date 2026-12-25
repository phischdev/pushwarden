package airlock

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// Large arguments must not take down the whole log: Warden then reads back less far and says so.
func TestAuditShrinksWhenTooLarge(t *testing.T) {
	const stored = 300
	size := 10
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		rows := make([]string, 0, n)
		for i := range min(n, stored) {
			rows = append(rows, fmt.Sprintf(`{"id":%d,"ts":"2026-12-18T01:19:00.000Z","agent_id":"a","tool":"t","result":"received","request_id":"r%d","args":%q}`, stored-i, i, strings.Repeat("x", size)))
		}
		fmt.Fprintf(w, "[%s]", strings.Join(rows, ","))
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	rows, complete, err := c.AuditPage(t.Context(), AuditNewest, 1000)
	if err != nil || len(rows) != stored || !complete {
		t.Fatalf("%d, %v, %v", len(rows), complete, err)
	}
	size = maxAuditBody / 200
	rows, complete, err = c.AuditPage(t.Context(), AuditNewest, 1000)
	if err != nil || len(rows) != 125 || complete {
		t.Fatalf("%d, %v, %v", len(rows), complete, err)
	}
}

// before and request_id go out the way Airlock's patch expects them; many calls go in portions.
func TestAuditQueries(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" {
			w.WriteHeader(404)
			return
		}
		asked = append(asked, r.URL.RawQuery)
		fmt.Fprint(w, `[{"id":7,"ts":"2026-12-18T01:19:00.000Z","agent_id":"a","tool":"t","result":"received","request_id":"r"}]`)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	if rows, end, err := c.AuditPage(t.Context(), 42, 1); err != nil || end || rows[0].ID != 7 {
		t.Fatal(rows, end, err)
	}
	ids := make([]string, 201)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	if rows, err := c.AuditCalls(t.Context(), ids); err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	if at, err := c.LastCall(t.Context(), "my agent"); err != nil || at.Year() != 2026 || asked[3] != "agent=my+agent&before=9007199254740991&limit=1" {
		t.Error(at, err, asked[3])
	}
	if len(asked) != 4 || asked[0] != "before=42&limit=1" || !strings.HasSuffix(asked[1], "C199") || asked[2] != "limit=10000&request_id=200" {
		t.Errorf("%q", asked)
	}
}

// Call chain: caused_by and trace_id on every line. Warden asks for follow-up calls only once Airlock knows the
// fields.
func TestAuditCallChain(t *testing.T) {
	var asked []string
	answer := `[{"id":1,"ts":"2026-12-18T01:19:00.000Z","agent_id":"a","tool":"t","result":"received","request_id":"r"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" {
			w.WriteHeader(404)
			return
		}
		asked = append(asked, r.URL.RawQuery)
		fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	if rows, err := c.AuditCaused(t.Context(), []string{"r"}); rows != nil || err != nil || len(asked) != 0 {
		t.Fatal("do not ask without the patch:", rows, err, asked)
	}
	answer = `[{"id":2,"ts":"2026-12-18T01:19:00.000Z","agent_id":"b","tool":"s/get","result":"received","request_id":"q","caused_by":"r","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"},{"id":1,"ts":"2026-12-18T01:19:00.000Z","agent_id":"a","tool":"t","result":"received","request_id":"r","caused_by":null,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}]`
	rows, _, err := c.AuditPage(t.Context(), AuditNewest, 10)
	if err != nil || rows[0].CausedBy != "r" || rows[1].CausedBy != "" || rows[0].TraceID != rows[1].TraceID || rows[0].TraceID == "" {
		t.Fatal(rows, err)
	}
	if _, err := c.AuditCaused(t.Context(), []string{"r", "x"}); err != nil || asked[len(asked)-1] != "caused_by=r%2Cx&limit=10000" {
		t.Error(err, asked)
	}
}

// sizedLog serves lines of the given size by limit, or one line per requested call.
func sizedLog(t *testing.T, stored, size int) *Client {
	args := strings.Repeat("x", size)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" {
			w.WriteHeader(404)
			return
		}
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		n = min(n, stored)
		if ids := r.URL.Query().Get("request_id"); ids != "" {
			n = len(strings.Split(ids, ","))
		}
		for i := range n {
			fmt.Fprintf(w, `%c{"id":%d,"ts":"2026-12-18T01:19:00.000Z","agent_id":"a","tool":"t","result":"received","args":%q}`, "[,"[min(i, 1)], stored-i, args)
		}
		fmt.Fprint(w, "]")
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, testSecret, nil)
}

// Even if only one line fits, or not even that, the log page must get further.
func TestAuditServesSingleLargeLines(t *testing.T) {
	for name, size := range map[string]int{"one fits": maxAuditBody/2 + 1, "too large alone": maxAuditBody + 1} {
		c := sizedLog(t, 12, size)
		if rows, end, err := c.AuditPage(t.Context(), AuditNewest, 12); err != nil || len(rows) != 1 || rows[0].ID != 12 || end {
			t.Errorf("%s: %d rows, %v, %v", name, len(rows), end, err)
		}
		if rows, err := c.AuditCalls(t.Context(), []string{"a", "b", "c"}); err != nil || len(rows) != 3 {
			t.Errorf("%s: %d calls, %v", name, len(rows), err)
		}
		if at, err := c.LastCall(t.Context(), "a"); err != nil || at.IsZero() {
			t.Errorf("%s: last call %v, %v", name, at, err)
		}
	}
}
