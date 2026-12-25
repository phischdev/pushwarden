package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"rsc.io/qr"
)

// passkeyCode: one-time code for another passkey. In the link the code comes after #; that part is never sent to a
// server and appears in no access log.
type passkeyCode struct {
	Code    string    `json:"code"`
	Link    string    `json:"link"`
	Expires time.Time `json:"expires"`
	// QR: the link as a QR code, one string of 0 and 1 per row. The page draws it itself, because the CSP allows
	// no data: images.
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
