package web

import (
	"io/fs"
	"net/http/httptest"
	"path"
	"testing"
)

// A module without a route breaks the whole page, and only in the browser.
func TestEveryStaticFileIsServed(t *testing.T) {
	served := map[string]staticFile{}
	for _, f := range staticFiles {
		served[f.name] = f
	}
	files, err := fs.ReadDir(static, "static")
	if err != nil || len(files) == 0 {
		t.Fatal(len(files), err)
	}
	types := map[string]string{
		".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
		".png": "image/png", ".webmanifest": "application/manifest+json",
	}
	for _, file := range files {
		f, ok := served[file.Name()]
		if !ok {
			t.Errorf("%s has no route", file.Name())
			continue
		}
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest("GET", "/"+file.Name(), nil))
		if w.Code != 200 || w.Body.Len() == 0 || w.Header().Get("Content-Type") != types[path.Ext(file.Name())] {
			t.Errorf("%s: %d, %d bytes, %q", file.Name(), w.Code, w.Body.Len(), w.Header().Get("Content-Type"))
		}
	}
}
