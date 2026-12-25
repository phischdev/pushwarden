package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"rsc.io/qr"
)

// passkeyCode: Einmal-Code für einen weiteren Passkey. Im Link steht der Code hinter #, dieser Teil geht
// nie an einen Server und landet in keinem Zugriffsprotokoll.
type passkeyCode struct {
	Code    string    `json:"code"`
	Link    string    `json:"link"`
	Expires time.Time `json:"expires"`
	// QR: der Link als QR-Code, je Zeile eine Zeichenkette aus 0 und 1. Die Seite zeichnet ihn selbst,
	// weil die CSP keine data:-Bilder erlaubt.
	QR []string `json:"qr"`
}

func (a *App) passkeyCodeBegin(w http.ResponseWriter, r *http.Request) {
	ca, err := a.cfg.Decider.BeginAddPasskey(r.Context(), SessionFrom(r.Context()).ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ca)
}

func (a *App) passkeyCodeFinish(w http.ResponseWriter, r *http.Request) {
	var out passkeyCode
	err := a.cfg.Decider.FinishAddPasskey(r.Context(), SessionFrom(r.Context()).ID, r, func(ctx context.Context) error {
		now := a.now()
		code, err := IssueCode(ctx, a.cfg.Store, now)
		out = passkeyCode{Code: code, Link: a.cfg.Auth.cfg.Origin + "/#code=" + code, Expires: now.Add(codeTTL).UTC()}
		if err != nil {
			return err
		}
		out.QR, err = qrRows(out.Link)
		return err
	})
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func qrRows(text string) ([]string, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	rows := make([]string, c.Size)
	for y := range rows {
		var b strings.Builder
		for x := range c.Size {
			if c.Black(x, y) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		rows[y] = b.String()
	}
	return rows, nil
}
