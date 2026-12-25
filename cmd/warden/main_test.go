package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
	"github.com/phischdev/pushwarden/internal/web"
)

const secret = "SEHR-GEHEIM"

func testEnv(t *testing.T, over map[string]string) func(string) string {
	m := map[string]string{
		"WARDEN_DB": filepath.Join(t.TempDir(), "w.db"), "WARDEN_ORIGIN": "https://warden.example.test",
		"WARDEN_RP_ID": "warden.example.test", "WARDEN_AIRLOCK_SECRET": secret,
	}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(testEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.listen != "127.0.0.1:8798" || c.airlockURL != "http://127.0.0.1:4113" || c.vapidSubject != "https://warden.example.test" || c.decide.CallGrants {
		t.Fatalf("%+v", c)
	}
}

func TestConfigErrors(t *testing.T) {
	_, err := loadConfig(func(string) string { return "" })
	if err == nil {
		t.Fatal("leere Umgebung angenommen")
	}
	for _, n := range []string{"WARDEN_DB", "WARDEN_ORIGIN", "WARDEN_RP_ID", "WARDEN_AIRLOCK_SECRET"} {
		if !strings.Contains(err.Error(), n+" ") {
			t.Errorf("%s nicht genannt: %v", n, err)
		}
	}
	for _, over := range []map[string]string{
		{"WARDEN_ORIGIN": "http://warden.example.test"}, {"WARDEN_ORIGIN": "https://warden.example.test/"},
		{"WARDEN_ORIGIN": "http://localhost/"}, {"WARDEN_ORIGIN": "http://Localhost:8798"}, {"WARDEN_ORIGIN": "http://127.0.0.1:8798"},
		{"WARDEN_ORIGIN": "http://evil.localhost:8798"}, {"WARDEN_ORIGIN": "http://localhost:80"}, {"WARDEN_ORIGIN": "http://u:p:8798"},
		{"WARDEN_ORIGIN": "https://u:" + secret + "@warden.example.test"},
		{"WARDEN_RP_ID": "evil.example"}, {"WARDEN_RP_ID": "arden.example.test"}, {"WARDEN_LISTEN": "8798"},
		{"WARDEN_AIRLOCK_URL": "http://u:" + secret + "@127.0.0.1:4113"}, {"WARDEN_AIRLOCK_URL": "ftp://x"},
		{"WARDEN_AIRLOCK_SECRET_FILE": "/x"}, {"WARDEN_AIRLOCK_SECRET": " \n"}, {"WARDEN_AIRLOCK_SECRET": secret + "\n" + secret},
		{"WARDEN_AIRLOCK_SECRET": "", "WARDEN_AIRLOCK_SECRET_FILE": "/gibt/es/nicht"},
		{"WARDEN_VAPID_SUBJECT": "jemand@example.com"}, {"WARDEN_CALL_GRANTS": "ja"}, {"WARDEN_HOOK_TOKEN": secret + "\n"}, {"WARDEN_HARMLESS_FILE": "/gibt/es/nicht"},
	} {
		_, err := loadConfig(testEnv(t, over))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%v: %v", over, err)
		}
	}
}

func TestSecretFromFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "s")
	os.WriteFile(f, []byte(secret+"\n"), 0o600)
	c, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_SECRET": "", "WARDEN_AIRLOCK_SECRET_FILE": f}))
	if err != nil || c.airlockSecret != secret {
		t.Fatal(err)
	}
}

func TestUnknownCommand(t *testing.T) {
	if run(t.Context(), []string{"cdoe"}, testEnv(t, nil), io.Discard) == nil {
		t.Fatal("angenommen")
	}
}

// Nach einem Absturz: offene Ansprüche werden unklar, Altes verschwindet, Grants trotz Halt werden widerrufen.
func TestStartRecoversPrunesAndSweeps(t *testing.T) {
	revoked := make(chan string, 10)
	al := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "DELETE":
			revoked <- r.URL.Path
			io.WriteString(w, "{}")
		case strings.HasSuffix(r.URL.Path, "/grants"):
			io.WriteString(w, `{"grants":[{"id":"g1"}]}`)
		default:
			io.WriteString(w, "[]")
		}
	}))
	defer al.Close()
	cfg, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL}))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Claim(t.Context(), "r1", store.LogEntry{At: time.Now(), RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Claim(t.Context(), "alt", store.LogEntry{At: time.Now().Add(-91 * 24 * time.Hour), RequestID: "alt"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetHalted(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()
	select {
	case p := <-revoked:
		if !strings.HasSuffix(p, "/g1") {
			t.Error(p)
		}
	case <-time.After(5 * time.Second):
		t.Error("Grant nicht widerrufen")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s, err := st.ClaimState(t.Context(), "r1"); err != nil || s != store.ClaimUnclear {
		t.Error(s, err)
	}
	if s, err := st.ClaimState(t.Context(), "alt"); err != nil || s != store.ClaimNone {
		t.Error(s, err)
	}
}

// Dienst und "warden code" laufen gleichzeitig gegen dieselbe Datenbank; SIGTERM beendet ihn sauber.
func TestServeCodeAndStop(t *testing.T) {
	al := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("Geheimnis fehlt")
		}
		io.WriteString(w, "[]")
	}))
	defer al.Close()
	env := testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL})
	var out bytes.Buffer
	if err := run(t.Context(), []string{"code"}, env, &out); err == nil || out.Len() != 0 {
		t.Fatal("Code ohne Datenbank")
	}
	cfg, err := loadConfig(env)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()

	base := "http://" + ln.Addr().String()
	resp, err := http.Get(base + "/api/sessions")
	if err != nil || resp.StatusCode != 401 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	if err := run(t.Context(), []string{"code"}, env, &out); err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSuffix(out.String(), "\n")
	if !regexp.MustCompile(`^[0-9A-Z]{20}$`).MatchString(code) {
		t.Fatalf("%q", code)
	}
	req, _ := http.NewRequest("POST", base+"/api/register/begin", strings.NewReader(`{"code":"`+code+`"}`))
	req.Header.Set("Origin", "https://warden.example.test")
	if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("beendet sich nicht")
	}
	if fi, err := os.Stat(cfg.db); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
}

// Ein Webhook löst sofort einen Abgleich aus, und eine offene Seite hält das Beenden nicht auf.
func TestHookKicksAndOpenPageDoesNotBlockStop(t *testing.T) {
	polls := make(chan struct{}, 100)
	al := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/pending") {
			polls <- struct{}{}
		}
		io.WriteString(w, "[]")
	}))
	defer al.Close()
	cfg, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL, "WARDEN_HOOK_TOKEN": "tok"}))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()
	<-polls
	start := time.Now()
	req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/hook", strings.NewReader(`{"egal":1}`))
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 204 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	<-polls
	if d := time.Since(start); d > pollEvery/2 {
		t.Fatalf("Abgleich erst nach %v", d)
	}

	st, err := store.Open(cfg.db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	call := func(method, path, token string, status int) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+ln.Addr().String()+path, nil)
		req.Header.Set("Origin", cfg.origin)
		req.AddCookie(&http.Cookie{Name: web.SessionCookie, Value: token})
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != status {
			t.Fatal(resp, err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	// Abmelden beendet die offene Verbindung dieser Sitzung.
	first := openSession(t, st, "s1")
	page := call("GET", "/api/events", first, 200)
	call("POST", "/api/logout", first, 204)
	ended := make(chan struct{})
	go func() { io.Copy(io.Discard, page.Body); close(ended) }()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("Verbindung überlebt das Abmelden")
	}

	call("GET", "/api/events", openSession(t, st, "s2"), 200)
	start = time.Now()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > shutdownTimeout/2 {
		t.Fatalf("Beenden dauerte %v", d)
	}
}

func openSession(t *testing.T, st *store.Store, id string) string {
	t.Helper()
	raw := bytes.Repeat([]byte(id), 16)
	c := testpasskey.New(t).Credential(t)
	if err := st.AddPasskey(t.Context(), "test", c, time.Now()); err != nil {
		t.Fatal(err)
	}
	s := store.Session{ID: id, Name: "test", ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.StartSession(t.Context(), c, c, s, sha256.Sum256(raw), sha256.Sum256([]byte(id)), "", time.Now()); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestServerLimits(t *testing.T) {
	s := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err == nil {
			t.Error("Körper unbegrenzt")
		}
	}))
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatal("Grenze fehlt")
	}
	s.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", maxBody+1))))
}

func TestRenderCommand(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "warden.yaml")
	os.WriteFile(in, []byte(`{"domain":"localhost"}`), 0o600)
	air := filepath.Join(dir, "airlock.yaml")
	os.WriteFile(air, []byte("providers: { demo: { type: http, url: http://demo:8080/mcp } }\nagents: { bot: {} }"), 0o600)
	args := []string{"render", "-input", in, "-airlock", air, "-hashes", filepath.Join(dir, "c.json"), "-secret", filepath.Join(dir, "m"), "-output", filepath.Join(dir, "a.yaml")}
	for _, want := range []string{"changed\n", "unchanged\n"} {
		var out strings.Builder
		if err := run(t.Context(), args, func(string) string { return "" }, &out); err != nil || out.String() != want {
			t.Fatalf("%q %v", out.String(), err)
		}
	}
	// Die Datei des Nutzers wird nie überschrieben.
	if err := run(t.Context(), []string{"render", "-input", in, "-airlock", air, "-hashes", filepath.Join(dir, "c.json"), "-secret", filepath.Join(dir, "m"), "-output", filepath.Join(dir, ".", "airlock.yaml")}, func(string) string { return "" }, io.Discard); err == nil {
		t.Error("eigene Datei überschrieben")
	}
	if err := run(t.Context(), []string{"render", "extra"}, func(string) string { return "" }, io.Discard); err == nil {
		t.Error("unbekanntes Argument")
	}
}

func TestLocalhostOrigin(t *testing.T) {
	for _, o := range []string{"http://localhost:8798", "http://localhost"} {
		c, err := loadConfig(testEnv(t, map[string]string{"WARDEN_ORIGIN": o, "WARDEN_RP_ID": "localhost"}))
		if err != nil || c.rpID != "localhost" || c.vapidSubject != "mailto:warden@localhost" {
			t.Errorf("%s: %+v %v", o, c, err)
		}
	}
}
