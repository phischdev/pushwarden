package web

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Katalog im Reiter „Rules“, nur zum Ansehen: ein reines Verzeichnis aller Werkzeuge als Baum. Was für
// wen gilt, steht unter „Active“ (rules.go, config_rules.go). Einzige Quelle ist Airlock.

// CatalogSource: airlock.Client erfüllt es.
type CatalogSource interface {
	Tools(ctx context.Context) ([]airlock.Tool, error)
	Health(ctx context.Context) (airlock.Health, error)
	Policy(ctx context.Context) (airlock.Policy, error)
}

const descriptionLimit = 240

// nodeView: eine Ebene oder ein Werkzeug.
type nodeView struct {
	Key   string `json:"key"` // Knoten „firetv:elevated“ oder der Rohname des Werkzeugs
	Label string `json:"label"`
	// Count: so viele Werkzeuge liegen darunter; 0 beim Werkzeug selbst.
	Count       int    `json:"count,omitempty"`
	Description string `json:"description,omitempty"`
	Original    string `json:"original,omitempty"`
	// Name: so sieht der Agent das Werkzeug, „firetv_elevated_install-apk“.
	Name string `json:"name,omitempty"`
	// Unsorted: bei der Ebene „Unsorted“: Airlock verbietet diese Werkzeuge, bis sie eingeordnet sind.
	Unsorted bool       `json:"unsorted,omitempty"`
	Missing  bool       `json:"missing,omitempty"` // in der Konfiguration, aber gerade nicht im Angebot
	Children []nodeView `json:"children,omitempty"`
}

type unsortedView struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type connectionView struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type catalogView struct {
	Nodes []nodeView `json:"nodes"`
	// Unsorted: Werkzeuge, die zu keinem Dienst gehören; kein Client sieht sie. Was in einem Dienst steht, aber in
	// keiner Ebene, hängt im Baum unter „Unsorted“ dieses Dienstes.
	Unsorted    []unsortedView   `json:"unsorted"`
	Connections []connectionView `json:"connections"`
}

// toolCache hält Airlocks Werkzeugliste (gut 700 KB), bis sich ihr Fingerabdruck ändert.
type toolCache struct {
	mu          sync.Mutex
	fingerprint string
	tools       map[string]string // Originalname -> Beschreibung
}

func (c *toolCache) get(ctx context.Context, src CatalogSource, fingerprint string) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tools != nil && fingerprint != "" && c.fingerprint == fingerprint {
		return c.tools, nil
	}
	list, err := src.Tools(ctx)
	if err != nil {
		return nil, err
	}
	tools := make(map[string]string, len(list))
	for _, t := range list {
		tools[t.Name] = summary(t.Description)
	}
	c.tools, c.fingerprint = tools, fingerprint
	return tools, nil
}

// summary: der erste Absatz. Beschreibungen stammen von fremden Servern und kommen nur als sichtbar gemachter Text an.
func summary(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n\n")
	return short(strings.Join(strings.Fields(s), " "), descriptionLimit)
}

func (a *App) catalogSource(w http.ResponseWriter) (CatalogSource, bool) {
	src, ok := a.cfg.Airlock.(CatalogSource)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, apiError{"The catalog is not available here.", "internal"})
		return nil, false
	}
	return src, true
}

func (a *App) catalog(w http.ResponseWriter, r *http.Request) {
	src, ok := a.catalogSource(w)
	if !ok {
		return
	}
	health, err := src.Health(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	tools, err := a.tools.get(r.Context(), src, health.Fingerprint)
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := src.Policy(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, buildCatalog(p, tools, health))
}

func buildCatalog(p airlock.Policy, tools map[string]string, health airlock.Health) catalogView {
	v := catalogView{Unsorted: []unsortedView{}, Connections: []connectionView{}}
	sorted, providers := map[string]bool{}, map[string]bool{}
	for _, t := range p.Tools {
		sorted[t.Original] = true
		providers[providerOf(t.Original)] = true
	}
	root := policyTree(p, tools)
	finish(&root)
	v.Nodes = root.Children
	for name, desc := range tools {
		// Nur Server, die einen Dienst haben; die Werkzeuge des Probe-Servers gehören mit Absicht zu keinem.
		if !sorted[name] && providers[providerOf(name)] {
			v.Unsorted = append(v.Unsorted, unsortedView{short(name, nameLimit), desc})
		}
	}
	slices.SortFunc(v.Unsorted, func(a, b unsortedView) int { return strings.Compare(a.Name, b.Name) })
	for name := range providers {
		status := health.Providers[name]
		if status == "" {
			status = "unknown"
		}
		v.Connections = append(v.Connections, connectionView{short(name, nameLimit), short(status, nameLimit)})
	}
	slices.SortFunc(v.Connections, func(a, b connectionView) int { return strings.Compare(a.Name, b.Name) })
	return v
}

// policyTree ordnet alle Werkzeuge unter Dienst und Ebene, in der Reihenfolge aus airlock.yaml; nicht eingeordnete
// unter „Unsorted“ am Ende des Dienstes. Werkzeuge nach Namen. tools: Beschreibungen, darf fehlen.
func policyTree(p airlock.Policy, tools map[string]string) nodeView {
	root := nodeView{Children: []nodeView{}}
	for _, s := range p.Services {
		service := nodeView{Key: s.ID, Label: short(s.ID, nameLimit)}
		for _, l := range s.Levels {
			service.Children = append(service.Children, nodeView{Key: s.ID + ":" + l.ID, Label: short(l.ID, nameLimit)})
		}
		root.Children = append(root.Children, service)
	}
	list := slices.Clone(p.Tools)
	slices.SortFunc(list, func(a, b airlock.PolicyTool) int { return strings.Compare(a.Path, b.Path) })
	for _, t := range list {
		insert(&root, t, nodeView{Key: t.Original, Label: short(lastPart(t.Path), nameLimit), Description: tools[t.Original],
			Name: short(t.Name, nameLimit), Original: short(t.Original, nameLimit), Missing: !t.Available})
	}
	// Ebenen ohne Werkzeug zeigen nichts.
	for i := range root.Children {
		root.Children[i].Children = slices.DeleteFunc(root.Children[i].Children, func(n nodeView) bool { return n.Children == nil })
	}
	root.Children = slices.DeleteFunc(root.Children, func(n nodeView) bool { return n.Children == nil })
	return root
}

func providerOf(name string) string { p, _, _ := strings.Cut(name, "/"); return p }

// insert hängt ein Werkzeug unter Dienst und Ebene; nicht eingeordnet unter „Unsorted“.
func insert(root *nodeView, t airlock.PolicyTool, leaf nodeView) {
	at := root
	keys := t.Nodes()
	if t.Level == "" {
		keys = append(keys, t.Service+":"+airlock.Unsorted)
	}
	for _, key := range keys {
		i := slices.IndexFunc(at.Children, func(n nodeView) bool { return n.Key == key })
		if i < 0 {
			n := nodeView{Key: key, Label: short(lastPart(key), nameLimit)}
			if t.Level == "" && key != t.Service {
				n.Label, n.Unsorted = "Unsorted", true
			}
			at.Children = append(at.Children, n)
			i = len(at.Children) - 1
		}
		at = &at.Children[i]
	}
	at.Children = append(at.Children, leaf)
}

// finish zählt die Werkzeuge je Ebene.
func finish(n *nodeView) {
	for i := range n.Children {
		c := &n.Children[i]
		finish(c)
		n.Count += max(c.Count, 1)
	}
}
