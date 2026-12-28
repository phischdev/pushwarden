package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io"
	"net/http"
	"time"
)

//go:embed static
var static embed.FS

type staticFile struct{ route, name, ctype, etag string }

var staticFiles = func() []staticFile {
	out := []staticFile{
		{route: "/{$}", name: "index.html", ctype: "text/html; charset=utf-8"},
		{route: "/app.css", ctype: "text/css; charset=utf-8"},
		{route: "/requests.css", ctype: "text/css; charset=utf-8"},
		{route: "/log.css", ctype: "text/css; charset=utf-8"},
		{route: "/rules.css", ctype: "text/css; charset=utf-8"},
		{route: "/app.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/logic.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/passkey.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/pull.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/search.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/logpages.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/clients.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/log.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/configrules.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/rules.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/catalog.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/api.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/ceremony.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/decisions.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/dom.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/icons.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/guard.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/messages.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/nav.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/presence.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/push.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/requestcard.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/requests.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/session.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/settings.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/state.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/sw.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/manifest.webmanifest", ctype: "application/manifest+json"},
		{route: "/icon-192.png", ctype: "image/png"},
		{route: "/icon-512.png", ctype: "image/png"},
		{route: "/apple-touch-icon.png", ctype: "image/png"},
	}
	for i := range out {
		f := &out[i]
		if f.name == "" {
			f.name = f.route[1:]
		}
		raw, err := static.ReadFile("static/" + f.name)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(raw)
		f.etag = `"` + hex.EncodeToString(sum[:8]) + `"`
	}
	return out
}()

func (f staticFile) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	file, err := static.Open("static/" + f.name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	// no-cache means ask again: after an update the new page runs at once, otherwise it only costs a 304.
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", f.ctype)
	w.Header().Set("ETag", f.etag)
	http.ServeContent(w, r, "", time.Time{}, file.(io.ReadSeeker))
}
