package web

import (
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/decide"
)

// Measures a flood of equal and nearly equal calls, the most expensive case for counting what is also approved.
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
	// Generous, because the test also runs with -race and on busy machines.
	if d > time.Second {
		t.Fatalf("too slow: %v", d)
	}
}
