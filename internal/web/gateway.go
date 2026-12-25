package web

import (
	"context"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// Gateway is everything the app needs from Airlock. The compiler checks it as a whole, so no handler has to find out
// at runtime that something is missing.
type Gateway interface {
	Source
	ActivitySource
	CatalogSource
	ClientsSource
	PauseSource
}

var _ Gateway = (*airlock.Client)(nil)

func (a *App) policyAndRules(ctx context.Context) (airlock.Policy, []airlock.Rule, error) {
	p, err := a.cfg.Airlock.Policy(ctx)
	if err != nil {
		return p, nil, err
	}
	list, err := a.cfg.Airlock.Rules(ctx)
	return p, list, err
}

// history: the decisions in Warden's own log, and the names of the sessions that made them.
func (a *App) history(ctx context.Context) ([]store.LogEntry, map[string]string, error) {
	decisions, err := a.cfg.Store.Log(ctx, decisionRows)
	if err != nil {
		return nil, nil, err
	}
	sessions, err := a.cfg.Store.Sessions(ctx, a.now())
	if err != nil {
		return nil, nil, err
	}
	names := make(map[string]string, len(sessions))
	for _, s := range sessions {
		names[s.ID] = s.Name
	}
	return decisions, names, nil
}
