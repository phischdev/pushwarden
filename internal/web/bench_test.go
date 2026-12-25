package web

import (
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/decide"
)

// Misst eine Flut gleicher und fast gleicher Aufrufe, der teuerste Fall fürs Zählen mit freigegebener.
func TestState500IsFast(t *testing.T) {
	s := newSite(t, decide.Config{CallGrants: true}, flood("boese", 0, 500)...)
	s.state()
	const rounds = 5
	begin := time.Now()
	for range rounds {
		s.b.want(200, "GET", "/api/requests", "")
	}
	d := time.Since(begin) / rounds
	t.Logf("500 Anfragen: %v je Abruf", d)
	// Großzügig, weil der Test auch mit -race und auf vollen Rechnern läuft.
	if d > time.Second {
		t.Fatalf("zu langsam: %v", d)
	}
}
