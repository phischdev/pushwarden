package web

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

type fakeAirlock struct {
	mu                               sync.Mutex
	reqs                             []airlock.Request
	err, approveErr, denyErr, grants error
	approved                         []string
	incomplete                       bool
}

func (f *fakeAirlock) Pending(context.Context) ([]airlock.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs), f.err
}

func (f *fakeAirlock) Approve(_ context.Context, id string, _ *airlock.Grant) (airlock.Approved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.approveErr != nil {
		return airlock.Approved{}, f.approveErr
	}
	f.approved = append(f.approved, id)
	f.reqs = slices.DeleteFunc(f.reqs, func(r airlock.Request) bool { return r.ID == id })
	return airlock.Approved{IDs: []string{id}, Incomplete: f.incomplete}, nil
}

func (f *fakeAirlock) Deny(_ context.Context, id, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.denyErr != nil {
		return f.denyErr
	}
	n := len(f.reqs)
	f.reqs = slices.DeleteFunc(f.reqs, func(r airlock.Request) bool { return r.ID == id })
	if len(f.reqs) == n {
		return airlock.ErrGone
	}
	return nil
}

func (f *fakeAirlock) Grants(context.Context) ([]string, error) {
	return nil, f.grants
}

func (f *fakeAirlock) RevokeGrant(context.Context, string) error { return nil }

// The rest of Gateway: an Airlock without rules, tools or log. Tests that need more override it.
func (f *fakeAirlock) Rules(context.Context) ([]airlock.Rule, error) { return nil, nil }

func (f *fakeAirlock) Policy(context.Context) (airlock.Policy, error) { return airlock.Policy{}, nil }

func (f *fakeAirlock) Tools(context.Context) ([]airlock.Tool, error) { return nil, nil }

func (f *fakeAirlock) Health(context.Context) (airlock.Health, error) { return airlock.Health{}, nil }

func (f *fakeAirlock) LastCall(context.Context, string) (time.Time, error) { return time.Time{}, nil }

func (f *fakeAirlock) PauseClient(context.Context, string, string) error { return nil }

func (f *fakeAirlock) AuditCalls(context.Context, []string) ([]airlock.AuditRow, error) {
	return nil, nil
}

func (f *fakeAirlock) AuditCovered(context.Context, []string) ([]airlock.AuditRow, error) {
	return nil, nil
}

func (f *fakeAirlock) AuditCaused(context.Context, []string) ([]airlock.AuditRow, error) {
	return nil, nil
}

func (f *fakeAirlock) AuditPage(context.Context, int64, int) ([]airlock.AuditRow, bool, error) {
	return nil, true, nil
}

func (f *fakeAirlock) set(fn func(*fakeAirlock)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}
