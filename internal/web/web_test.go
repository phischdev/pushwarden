package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/decide"
)

const csp = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

func TestCSPHeader(t *testing.T) {
	s := newSite(t, decide.Config{})
	for _, p := range []string{"/", "/app.js", "/sw.js", "/api/requests", "/api/doesnotexist", "/hook", "/doesnotexist"} {
		h := s.b.do("GET", p, nil).Header()
		if h.Get("Content-Security-Policy") != csp || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Strict-Transport-Security") != "max-age=31536000" {
			t.Errorf("%s: %v", p, h)
		}
		if strings.HasPrefix(p, "/api/") != (h.Get("Cache-Control") == "no-store") {
			t.Errorf("%s: Cache-Control %q", p, h.Get("Cache-Control"))
		}
	}
}

func TestStrictTransportOnlyForPublicHTTPS(t *testing.T) {
	for origin, want := range map[string]string{
		"https://warden.example.test": "max-age=31536000", "https://warden.example.test:8443": "max-age=31536000",
		"http://localhost:8798": "", "https://localhost:8443": "", "https://warden.localhost": "", "": "",
	} {
		w := httptest.NewRecorder()
		secureHeaders(strictTransport(origin), http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if got := w.Header().Get("Strict-Transport-Security"); got != want {
			t.Errorf("%q: %q, want %q", origin, got, want)
		}
	}
}

func TestStaticFiles(t *testing.T) {
	s := newSite(t, decide.Config{})
	for p, ct := range map[string]string{
		"/": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8", "/logic.js": "text/javascript; charset=utf-8", "/passkey.js": "text/javascript; charset=utf-8", "/pull.js": "text/javascript; charset=utf-8", "/log.js": "text/javascript; charset=utf-8", "/clients.js": "text/javascript; charset=utf-8", "/logpages.js": "text/javascript; charset=utf-8", "/search.js": "text/javascript; charset=utf-8", "/rules.js": "text/javascript; charset=utf-8", "/catalog.js": "text/javascript; charset=utf-8",
		"/sw.js": "text/javascript; charset=utf-8", "/app.css": "text/css; charset=utf-8", "/manifest.webmanifest": "application/manifest+json",
		"/icon-192.png": "image/png", "/icon-512.png": "image/png", "/apple-touch-icon.png": "image/png",
	} {
		// Reachable without signing in, but contains no data either.
		w := s.browser().want(200, "GET", p, "")
		if w.Header().Get("Content-Type") != ct || w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("ETag") == "" {
			t.Errorf("%s: %v", p, w.Header())
		}
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("If-None-Match", w.Header().Get("ETag"))
		w2 := httptest.NewRecorder()
		s.h.ServeHTTP(w2, r)
		if w2.Code != 304 {
			t.Errorf("%s: %d", p, w2.Code)
		}
	}
	var m struct{ Icons []struct{ Src string } }
	if err := json.Unmarshal(s.b.want(200, "GET", "/manifest.webmanifest", "").Body.Bytes(), &m); err != nil || len(m.Icons) == 0 {
		t.Fatal(err)
	}
	for _, i := range m.Icons {
		s.b.want(200, "GET", i.Src, "")
	}
}

func TestAppRoutesNeedSession(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"a":"SECRET"}`))
	for _, r := range s.app.routes() {
		m, p, _ := strings.Cut(r.pattern, " ")
		w := s.browser().want(401, m, strings.ReplaceAll(p, "{id}", "r1"), "{}")
		if strings.Contains(w.Body.String(), "SECRET") {
			t.Error(p)
		}
	}
}

func TestPostNeedsOwnOrigin(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	n := 0
	for _, r := range s.app.routes() {
		m, p, _ := strings.Cut(r.pattern, " ")
		if m == "GET" {
			continue
		}
		n++
		for _, o := range []string{"", "https://evil.example", "null"} {
			s.b.origin = o
			s.b.want(403, m, strings.ReplaceAll(p, "{id}", "r1"), "{}")
		}
	}
	if n < 9 || len(s.al.reqs) != 1 {
		t.Fatal(n)
	}
}

func TestFetchSiteMustBeSameOrigin(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	do := func(method, path string, site ...string) int {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Origin", origin)
		r.Header["Sec-Fetch-Site"] = site
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.b.cookies[SessionCookie]})
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, r)
		return w.Code
	}
	for _, site := range [][]string{{"cross-site"}, {"same-site"}, {"none"}, {""}, {"same-origin", "cross-site"}} {
		for _, p := range [][2]string{{"GET", "/api/requests"}, {"GET", "/api/events"}, {"GET", "/api/sessions"}, {"POST", "/api/requests/r1/deny"}, {"POST", "/api/login/begin"}} {
			if c := do(p[0], p[1], site...); c != 403 {
				t.Errorf("%v %v: %d", site, p, c)
			}
		}
		if c := do("GET", "/", site...); c != 200 {
			t.Errorf("page: %d", c)
		}
	}
	if do("GET", "/api/requests", "same-origin") != 200 || do("GET", "/api/requests") != 200 {
		t.Error("own page refused")
	}
}

// Runs only if node is in the path (dev shell).
func TestPageLogic(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node missing")
	}
	if out, err := exec.CommandContext(t.Context(), node, "--test", "testdata/logic.test.mjs", "testdata/log.test.mjs", "testdata/clients.test.mjs", "testdata/logpages.test.mjs", "testdata/rules.test.mjs", "testdata/catalog.test.mjs").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
