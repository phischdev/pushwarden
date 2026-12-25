package render

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// toolNameRE allows the characters that are usual in tool names. Anything else a server sends stays out of the draft:
// Airlock reads "*" in a list as a pattern, and other characters could change the meaning of the YAML.
var toolNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./:-]{0,127}$`)

// ToolsDraft writes a draft of the tool_groups for one server from airlock.yaml: a service with the levels read and
// elevated. read holds only what the server itself calls read-only. That is the server's claim; the user decides.
//
// offered is a file with Airlock's answer to GET /admin/tools. It works for every provider, also with OAuth. Without it
// Warden asks the server itself, which only works for simple HTTP servers.
func ToolsDraft(ctx context.Context, airlock, offered, server string, env func(string) string, out io.Writer) error {
	user, err := readAirlock(airlock)
	if err != nil {
		return err
	}
	s := user.get("providers").get(server)
	if s == nil && offered == "" {
		return &Error{fmt.Sprintf("no provider %q in airlock.yaml", server)}
	}
	var found []listed
	if offered != "" {
		found, err = listedBy(offered, server)
	} else {
		found, err = ask(ctx, s, server, env)
	}
	if err != nil {
		return err
	}
	return writeDraft(out, server, found)
}

func writeDraft(out io.Writer, server string, found []listed) error {
	var read, rest, odd []string
	for _, t := range found {
		switch {
		case !toolNameRE.MatchString(t.name):
			odd = append(odd, t.name)
		case t.readOnly:
			read = append(read, t.name)
		default:
			rest = append(rest, t.name)
		}
	}
	slices.Sort(read)
	slices.Sort(rest)
	fmt.Fprintf(out, "# %d tools. Check the split: \"read\" is only what the server itself calls read-only.\n", len(read)+len(rest))
	if len(odd) > 0 {
		fmt.Fprintf(out, "# Left out because of unusual characters in the name: %d, for example %.60q\n", len(odd), odd[0])
	}
	fmt.Fprintf(out, "# For airlock.yaml; give the service to an agent with agents.<name>.services: [%s]\ntool_groups:\n  %s:\n    match: %q\n    levels:\n",
		serviceID(server), serviceID(server), server+"/*")
	for _, l := range []struct {
		name  string
		tools []string
	}{{"read", read}, {"elevated", rest}} {
		if len(l.tools) == 0 {
			continue
		}
		list, err := flowList(l.tools)
		if err != nil {
			return err
		}
		// No includes: whether an Allow on elevated covers read as well is the user's choice.
		fmt.Fprintf(out, "      %s: { tools: %s }\n", l.name, list)
	}
	return nil
}

// flowList writes names as [a, b]. The YAML library puts quotes around names that would not be read as text, such as
// "yes" or "123".
func flowList(names []string) (string, error) {
	var n yaml.Node
	if err := n.Encode(names); err != nil {
		return "", err
	}
	n.Style = yaml.FlowStyle
	raw, err := yaml.Marshal(&n)
	return strings.TrimSpace(string(raw)), err
}

// serviceID turns a provider name into a service name. Airlock allows only lowercase letters, digits and hyphens there.
func serviceID(provider string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '-'
	}, provider)
}

type listed struct {
	name     string
	readOnly bool
}

type wireTool struct {
	Name        string `json:"name"`
	Annotations struct {
		ReadOnlyHint bool `json:"readOnlyHint"`
	} `json:"annotations"`
}

func listedBy(name, server string) ([]listed, error) {
	raw, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var all struct {
		Tools []wireTool `json:"tools"`
	}
	if json.Unmarshal(raw, &all) != nil {
		return nil, &Error{filepath.Base(name) + ": not a tool list from Airlock"}
	}
	var out []listed
	for _, t := range all.Tools {
		if original, ok := strings.CutPrefix(t.Name, server+"/"); ok {
			out = append(out, listed{original, t.Annotations.ReadOnlyHint})
		}
	}
	if out == nil {
		return nil, &Error{fmt.Sprintf("Airlock lists no tools of %s. Is it in airlock.yaml, applied and reachable?", server)}
	}
	return out, nil
}
