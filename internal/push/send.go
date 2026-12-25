package push

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/SherClockHolmes/webpush-go"
)

func (p *Pusher) send(ctx context.Context, j job) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	resp, err := webpush.SendNotificationWithContext(ctx, []byte(payload),
		&webpush.Subscription{Endpoint: j.sub.Endpoint, Keys: webpush.Keys{P256dh: j.sub.P256dh, Auth: j.sub.Auth}},
		&webpush.Options{HTTPClient: p.http, Subscriber: p.subject, TTL: int(j.ttl / time.Second),
			Urgency: webpush.UrgencyHigh, VAPIDPublicKey: p.pub, VAPIDPrivateKey: p.priv})
	short := j.device[:8]
	if err != nil {
		slog.Warn("Push failed", "device", short, "err", withoutURL(err))
		// After a timeout the push may have arrived, after a connection error it has not.
		if notSent(err) {
			p.unmark(j)
		}
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch s := resp.StatusCode; {
	case s == http.StatusNotFound || s == http.StatusGone:
		slog.Info("Push subscription expired and removed", "device", short)
		if err := p.st.DropPushSub(context.WithoutCancel(ctx), j.sub.Endpoint); err != nil {
			slog.Error("Push subscription not removed", "err", err)
		}
	case s == http.StatusTooManyRequests || s >= 500:
		slog.Warn("Push service overloaded, trying again", "device", short, "status", s)
		p.unmark(j)
	case s >= 300:
		slog.Warn("Push rejected", "device", short, "status", s)
	}
}

// unmark allows a new attempt. The limit per agent still applies, so it comes after 30 s.
func (p *Pusher) unmark(j job) {
	p.mu.Lock()
	for _, id := range j.ids {
		if it := p.items[id]; it != nil {
			delete(it.sent, j.device)
		}
	}
	p.mu.Unlock()
	if err := p.st.UnmarkPush(context.Background(), j.device, j.ids); err != nil {
		slog.Error("Push: state not saved", "err", err)
	}
	p.wake()
}

// notSent: there was not even a connection, so the push cannot have arrived.
func notSent(err error) bool {
	op := (*net.OpError)(nil)
	return errors.Is(err, errProxy) || errors.As(err, &op) && (op.Op == "dial" || op.Op == "proxyconnect")
}

// withoutURL: the address of a push subscription is a secret and does not belong in the log.
func withoutURL(err error) error {
	if u := (*url.Error)(nil); errors.As(err, &u) {
		return u.Err
	}
	return err
}
