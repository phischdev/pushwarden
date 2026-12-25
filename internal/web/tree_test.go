package web

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// tt: ein Werkzeug für treeOf. path „dienst/ebene:werkzeug“, Ebene „unsorted“ heißt nicht eingeordnet.
type tt struct {
	path    string
	agents  map[string]string // Client -> base; „unsorted“ heißt deny mit diesem Grund
	exact   bool
	missing bool
}

// raw: der Rohname zu einem kurzen Pfad, „tv/control:tap“ -> „mj/tv__tap“.
func raw(path string) string {
	level, leaf, _ := strings.Cut(path, ":")
	service, _, _ := strings.Cut(level, "/")
	return "mj/" + service + "__" + leaf
}

// treeOf baut eine Policy, wie Airlock sie mit tool_groups liefert. includes: „dienst:ebene“ -> eingeschlossene Ebenen.
func treeOf(t *testing.T, agents []string, groups map[string][]string, includes map[string][]string, tools ...tt) airlock.Policy {
	t.Helper()
	type level struct {
		ID       string   `json:"id"`
		Includes []string `json:"includes"`
		Covers   []string `json:"covers"`
	}
	type service struct {
		ID     string   `json:"id"`
		Match  []string `json:"match"`
		Levels []level  `json:"levels"`
	}
	var services []service
	var wire []map[string]any
	has := map[string][]string{}
	for _, x := range tools {
		lv, leaf, _ := strings.Cut(x.path, ":")
		svc, lid, _ := strings.Cut(lv, "/")
		i := slices.IndexFunc(services, func(s service) bool { return s.ID == svc })
		if i < 0 {
			services = append(services, service{ID: svc, Match: []string{"mj/" + svc + "__*"}})
			i = len(services) - 1
		}
		if lid != airlock.Unsorted && !slices.ContainsFunc(services[i].Levels, func(l level) bool { return l.ID == lid }) {
			services[i].Levels = append(services[i].Levels, level{ID: lid, Includes: includes[svc+":"+lid]})
		}
		bases := map[string]map[string]string{}
		for a, b := range x.agents {
			bases[a] = map[string]string{"base": b}
			if b == "unsorted" {
				bases[a] = map[string]string{"base": "deny", "reason": "not sorted into a level yet"}
			}
			if b != "none" && !slices.Contains(has[a], svc) {
				has[a] = append(has[a], svc)
			}
		}
		var lvl any = lid
		if lid == airlock.Unsorted {
			lvl = nil
		}
		wire = append(wire, map[string]any{"tool": raw(x.path), "name": svc + "_" + lid + "_" + strings.ReplaceAll(leaf, "_", "-"),
			"service": svc, "level": lvl, "available": !x.missing, "exactOnly": x.exact, "agents": bases})
	}
	for i := range services {
		for j, l := range services[i].Levels {
			covers := []string{l.ID}
			for k := 0; k < len(covers); k++ {
				for _, inc := range includes[services[i].ID+":"+covers[k]] {
					if !slices.Contains(covers, inc) {
						covers = append(covers, inc)
					}
				}
			}
			services[i].Levels[j].Covers = covers
			if services[i].Levels[j].Includes == nil {
				services[i].Levels[j].Includes = []string{}
			}
		}
	}
	data, err := json.Marshal(map[string]any{"agents": agents, "groups": groups,
		"tree": map[string]any{"services": services, "agents": has, "tools": wire}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := airlock.ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTreeOf(t *testing.T) {
	p := treeOf(t, []string{"a"}, nil, map[string][]string{"tv:elevated": {"control"}},
		tt{path: "tv/control:tap", agents: map[string]string{"a": "ask"}}, tt{path: "tv/elevated:install_apk"}, tt{path: "tv/unsorted:odd"})
	x, _ := p.Tool("mj/tv__install_apk")
	o, _ := p.Tool("mj/tv__odd")
	if x.Path != "tv:elevated:install-apk" || o.Level != "" || !slices.Equal(p.Includes("tv:elevated"), []string{"tv:control"}) {
		t.Errorf("%+v %+v", x, o)
	}
}
