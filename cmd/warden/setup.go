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

// Befehle für die Einrichtung (früher setup.mjs): render, env, token, tools. warden.yaml ist Wardens Teil,
// airlock.yaml Airlocks eigene Konfiguration mit den Providern.

// owner: eine UID als Flag; leer heißt nicht ändern.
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
	*f.o = render.Owner{UID: uid, GID: uid, Set: true} // wie in den Images: Gruppe gleich Benutzer
	return nil
}

func setupCommand(ctx context.Context, args []string, env func(string) string, out io.Writer) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o := render.Options{}
	fs.StringVar(&o.Input, "input", "warden.yaml", "warden.yaml mit domain, https und approval_timeout")
	fs.StringVar(&o.Hashes, "hashes", "clients.json", "SHA-256 der Tokens je Client")
	usage := map[string]string{
		"render": "warden render [-input f] [-airlock f] [-hashes f] [-secret f] [-session-key f] [-output f] [-tools f] [-output-owner uid] [-secret-copy f] [-secret-copy-owner uid] [-data dir] [-data-owner uid] [-draft f]",
		"env":    "warden env [-input f]",
		"token":  "warden token [-airlock f] [-hashes f] <agent>",
		"tools":  "warden tools [-airlock f] [-tools f] <server>",
	}[args[0]]
	if args[0] == "render" || args[0] == "tools" || args[0] == "token" {
		fs.StringVar(&o.Airlock, "airlock", "airlock.yaml", "airlock.yaml des Nutzers in Airlocks Format, vor allem die Provider")
		fs.StringVar(&o.Tools, "tools", "", "Antwort von GET /admin/tools als Datei: für Muster wie get_* und als Werkzeugliste")
	}
	if args[0] == "render" {
		fs.StringVar(&o.Secret, "secret", "management", "Management-Geheimnis, wird angelegt, wenn es fehlt")
		fs.StringVar(&o.SessionKey, "session-key", "", "Schlüssel für Airlocks Session-IDs, wird angelegt, wenn er fehlt (Vorgabe: session-id-key neben -secret)")
		fs.StringVar(&o.Output, "output", "airlock.generated.yaml", "erzeugte Konfiguration für Airlock")
		fs.Var(owner{&o.OutputOwner}, "output-owner", "UID, der die erzeugte Konfiguration gehört (dann nur für ihn lesbar)")
		fs.StringVar(&o.SecretCopy, "secret-copy", "", "das Geheimnis noch einmal, für die App")
		fs.Var(owner{&o.SecretCopyOwner}, "secret-copy-owner", "UID, der die Kopie gehört")
		fs.StringVar(&o.Data, "data", "", "Datenverzeichnis des Gateways")
		fs.Var(owner{&o.DataOwner}, "data-owner", "UID, der es gehört, nur für sie")
		fs.StringVar(&o.Draft, "draft", "", "nur einen Entwurf hierhin schreiben, zum Prüfen mit Airlock; druckt die Namen aus secrets.env")
	}
	want := map[string]int{"render": 0, "env": 0, "token": 1, "tools": 1}[args[0]]
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != want {
		return fmt.Errorf("Aufruf: %s", usage)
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
