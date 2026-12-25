package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/phischdev/pushwarden/internal/render"
)

// The setup commands: render, env, token, tools. warden.yaml is Warden's part, airlock.yaml is Airlock's own
// configuration with the providers.

// owner is a flag that takes a user id. Without it the owner stays as it is.
type owner struct{ o *render.Owner }

func (f owner) String() string {
	if f.o == nil || !f.o.Set {
		return ""
	}
	return strconv.Itoa(f.o.UID)
}

func (f owner) Set(s string) error {
	uid, err := strconv.Atoi(s)
	if err != nil || uid < 0 {
		return fmt.Errorf("not a user id: %q", s)
	}
	*f.o = render.Owner{UID: uid, GID: uid, Set: true} // as in the images: group and user have the same id
	return nil
}

func setupCommand(ctx context.Context, args []string, env func(string) string, out io.Writer) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o := render.Options{}
	fs.StringVar(&o.Input, "input", "warden.yaml", "warden.yaml with domain, https and approval_timeout")
	fs.StringVar(&o.Hashes, "hashes", "clients.json", "SHA-256 of the token of each client")
	usage := map[string]string{
		"render": "warden render [-input f] [-airlock f] [-hashes f] [-secret f] [-session-key f] [-output f] [-tools f] [-output-owner uid] [-secret-copy f] [-secret-copy-owner uid] [-data dir] [-data-owner uid] [-draft f]",
		"env":    "warden env [-input f]",
		"token":  "warden token [-airlock f] [-hashes f] <agent>",
		"tools":  "warden tools [-airlock f] [-tools f] <server>",
	}[args[0]]
	if args[0] == "render" || args[0] == "tools" || args[0] == "token" {
		fs.StringVar(&o.Airlock, "airlock", "airlock.yaml", "your airlock.yaml in Airlock's format, above all the providers")
		fs.StringVar(&o.Tools, "tools", "", "file with the answer to GET /admin/tools, used as the list of tools")
	}
	if args[0] == "render" {
		fs.StringVar(&o.Secret, "secret", "management", "management secret, created if the file is missing")
		fs.StringVar(&o.SessionKey, "session-key", "", "key for Airlock's session ids, created if the file is missing (default: session-id-key next to -secret)")
		fs.StringVar(&o.Output, "output", "airlock.generated.yaml", "generated configuration for Airlock")
		fs.Var(owner{&o.OutputOwner}, "output-owner", "user id that owns the generated configuration and alone can read it")
		fs.StringVar(&o.SecretCopy, "secret-copy", "", "a second copy of the secret, for the app")
		fs.Var(owner{&o.SecretCopyOwner}, "secret-copy-owner", "user id that owns the copy")
		fs.StringVar(&o.Data, "data", "", "data directory of the gateway")
		fs.Var(owner{&o.DataOwner}, "data-owner", "user id that owns it and alone can read it")
		fs.StringVar(&o.Draft, "draft", "", "write only a draft to this place, for a check by Airlock; prints the names needed from secrets.env")
	}
	want := map[string]int{"render": 0, "env": 0, "token": 1, "tools": 1}[args[0]]
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != want {
		return fmt.Errorf("usage: %s", usage)
	}
	switch args[0] {
	case "env":
		text, err := render.Env(o.Input)
		if err == nil {
			_, err = io.WriteString(out, text)
		}
		return err
	case "token":
		value, err := render.Token(o.Airlock, o.Hashes, fs.Arg(0))
		if err == nil {
			fmt.Fprintln(out, value)
		}
		return err
	case "tools":
		return render.ToolsDraft(ctx, o.Airlock, o.Tools, fs.Arg(0), env, out)
	}
	return runRender(o, out)
}

func runRender(o render.Options, out io.Writer) error {
	res, err := render.Run(o)
	if err != nil {
		return err
	}
	for _, n := range res.Config.Notes {
		fmt.Fprintln(os.Stderr, "Note:", n)
	}
	for _, c := range res.Missing {
		fmt.Fprintf(os.Stderr, "Client %q has no token yet: ./warden token %s\n", c, c)
	}
	switch {
	case o.Draft != "":
		if len(res.Refs) > 0 {
			fmt.Fprintln(out, strings.Join(res.Refs, "\n"))
		}
	case res.Changed:
		fmt.Fprintln(out, "changed")
	default:
		fmt.Fprintln(out, "unchanged")
	}
	return nil
}
