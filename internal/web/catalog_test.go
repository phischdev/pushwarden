package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

type catalogAirlock struct {
	*fakeAirlock
	fetched int
	policy  string
}

func (f *catalogAirlock) Tools(context.Context) ([]airlock.Tool, error) {
	f.fetched++
	return []airlock.Tool{{Name: "mj/tv__tap", Description: "<b>Taps</b>\nthe screen.\n\nLong details"}, {Name: "mj/tv__install"},
		{Name: "mj/new__thing", Description: "New"}, {Name: "probe/echo"}}, nil
}
func (f *catalogAirlock) Health(context.Context) (airlock.Health, error) {
	return airlock.Health{Providers: map[string]string{"mj": "ok", "probe": "ok"}, Fingerprint: "f1"}, nil
}
func (f *catalogAirlock) Rules(context.Context) ([]airlock.Rule, error) { return nil, nil }
func (f *catalogAirlock) Policy(context.Context) (airlock.Policy, error) {
	return airlock.ParsePolicy([]byte(f.policy))
}

// Die Gruppen heißen hier absichtlich anders als heute: Der Katalog nimmt keine Namen an.
const policySample = `{"agents":["claude-laptop","agent-a","test"],"tree":{
 "services":[{"id":"tv","match":["mj/tv__*"],"levels":[{"id":"normal","includes":[],"covers":["normal"]},{"id":"admin","includes":["normal"],"covers":["admin","normal"]},{"id":"empty","includes":[],"covers":["empty"]}]}],
 "agents":{"claude-laptop":["tv"],"agent-a":["tv"]},
 "tools":[
 {"tool":"mj/tv__tap","name":"tv_normal_tap","service":"tv","level":"normal","available":true,"agents":{"claude-laptop":{"base":"ask"},"agent-a":{"base":"none"}}},
 {"tool":"mj/tv__key","name":"tv_normal_key","service":"tv","level":"normal","available":false,"agents":{"claude-laptop":{"base":"ask"},"agent-a":{"base":"none"}}},
 {"tool":"mj/tv__install","name":"tv_admin_install","service":"tv","level":"admin","available":true,"agents":{"claude-laptop":{"base":"ask"},"agent-a":{"base":"allow"}}},
 {"tool":"mj/tv__odd","name":"tv_unsorted_odd","service":"tv","level":null,"available":true,"agents":{"claude-laptop":{"base":"deny","reason":"not sorted into a level yet"},"agent-a":{"base":"none"}}}]}}`

func TestCatalog(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	al := &catalogAirlock{fakeAirlock: s.al, policy: policySample}
	s.app.cfg.Airlock = al
	raw := s.b.want(200, "GET", "/api/catalog", "").Body.String()
	if strings.Contains(raw, "agent-a") || strings.Contains(raw, "policy") {
		t.Error("Der Katalog ist ein Verzeichnis, Regeln stehen unter Active")
	}
	var v catalogView
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	got := map[string]nodeView{}
	var walk func([]nodeView)
	walk = func(ns []nodeView) {
		for _, n := range ns {
			got[n.Key] = n
			walk(n.Children)
		}
	}
	walk(v.Nodes)
	// Ebenen in der Reihenfolge aus airlock.yaml, leere fehlen, nicht Eingeordnetes zuletzt unter „Unsorted“.
	if n := got["tv"]; len(v.Nodes) != 1 || n.Count != 4 || len(n.Children) != 3 || n.Children[0].Label != "normal" || n.Children[1].Label != "admin" ||
		n.Children[2].Label != "Unsorted" || !n.Children[2].Unsorted || n.Children[2].Children[0].Key != "mj/tv__odd" {
		t.Errorf("%+v", v.Nodes)
	}
	if n := got["mj/tv__tap"]; n.Description != "<b>Taps</b> the screen." || n.Missing || !got["mj/tv__key"].Missing || n.Label != "tap" || n.Name != "tv_normal_tap" {
		t.Errorf("%+v", n)
	}
	if len(v.Unsorted) != 1 || v.Unsorted[0].Name != "mj/new__thing" || len(v.Connections) != 1 || v.Connections[0].Status != "ok" {
		t.Errorf("%+v %+v", v.Unsorted, v.Connections)
	}
	s.b.want(200, "GET", "/api/catalog", "")
	if al.fetched != 1 {
		t.Errorf("Liste %d-mal geholt", al.fetched)
	}
}

// Der Katalog ist nur zum Ansehen: Außer der einen Leseroute gibt es nichts.
func TestCatalogIsReadOnly(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	for _, r := range s.app.routes() {
		if strings.Contains(r.pattern, "catalog") && r.pattern != "GET /api/catalog" || strings.Contains(r.pattern, "rules/new") {
			t.Error(r.pattern)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if w := s.b.do(m, "/api/catalog", []byte("{}")); w.Code != 405 {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
}
