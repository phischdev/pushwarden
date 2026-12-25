package web

import (
	"log/slog"
	"sync"
	"time"
)

const (
	maxWarns   = 10
	warnWindow = time.Minute
)

// warner hält das Log lesbar, wenn jemand mit ungültigen Anmeldungen flutet: höchstens maxWarns Zeilen
// je Fenster, danach an dessen Ende eine mit der Anzahl der übrigen.
type warner struct {
	mu   sync.Mutex
	end  time.Time
	n    int
	more int
}

func (l *warner) warn(msg string, args ...any) {
	l.mu.Lock()
	now := time.Now()
	if !now.Before(l.end) {
		l.end, l.n = now.Add(warnWindow), 0
	}
	l.n++
	show := l.n <= maxWarns
	if !show {
		if l.more++; l.more == 1 {
			time.AfterFunc(l.end.Sub(now), l.summary)
		}
	}
	l.mu.Unlock()
	if show {
		slog.Warn(msg, args...)
	}
}

func (l *warner) summary() {
	l.mu.Lock()
	n := l.more
	l.more = 0
	l.mu.Unlock()
	slog.Warn("Weitere Anmeldungen abgelehnt", "anzahl", n)
}
