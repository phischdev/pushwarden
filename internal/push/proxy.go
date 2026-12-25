package push

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// maxTunnels begrenzt, wie viele Verbindungen gleichzeitig offen sein dürfen.
	maxTunnels = 32
	tunnelIdle = 2 * time.Minute
)

// errProxy: Der Tunnel kam nicht zustande, der Push wurde also sicher nicht verschickt.
var errProxy = errors.New("push: Ausgang hat die Verbindung nicht aufgebaut")

// ProxyClient erreicht die Push-Dienste nur über den Ausgang (siehe Proxy). Die Verschlüsselung geht
// weiter bis zum Push-Dienst, der Ausgang sieht nur den Hostnamen.
func ProxyClient(proxy *url.URL) *http.Client {
	c := NewHTTPClient()
	t := c.Transport.(*http.Transport)
	t.Proxy = http.ProxyURL(proxy)
	t.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
		if r.StatusCode != http.StatusOK {
			return errProxy
		}
		return nil
	}
	return c
}

// Proxy ist der einzige Weg aus dem Warden-Netz nach draußen: nur CONNECT, nur Port 443, nur die
// bekannten Push-Dienste und nur öffentliche Adressen.
type Proxy struct {
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, addr string) (net.Conn, error)
	slots   chan struct{}
}

func NewProxy() *Proxy {
	d := &net.Dialer{Timeout: dialTimeout}
	return &Proxy{
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial:  func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) },
		slots: make(chan struct{}, maxTunnels),
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if r.Method != http.MethodConnect || err != nil || port != "443" || !hostRE.MatchString(host) {
		http.Error(w, "not allowed", http.StatusForbidden)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "zu viele Verbindungen", http.StatusServiceUnavailable)
		return
	}
	out, err := p.connect(r.Context(), host)
	if err != nil {
		slog.Warn("Ausgang: Push-Dienst nicht erreichbar", "host", host, "fehler", err)
		http.Error(w, "unreachable", http.StatusBadGateway)
		return
	}
	defer out.Close()
	in, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "not possible", http.StatusInternalServerError)
		return
	}
	defer in.Close()
	// Die Zeitgrenzen des HTTP-Servers gelten sonst weiter.
	in.SetDeadline(time.Time{})
	if _, err := io.WriteString(in, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	var wg sync.WaitGroup
	// Endet eine Richtung, endet der Tunnel.
	end := func() { in.Close(); out.Close() }
	wg.Go(func() { defer end(); pipe(out, buf.Reader, in, out) })
	wg.Go(func() { defer end(); pipe(in, out, in, out) })
	wg.Wait()
}

// connect löst selbst auf und wählt genau die geprüfte Adresse: Zeigte ein Name nach innen, wäre die
// Host-Liste sonst wertlos.
func (p *Proxy) connect(ctx context.Context, host string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	err = errors.New("keine öffentliche Adresse")
	for _, a := range addrs {
		if a = a.Unmap(); !public(a) {
			continue
		}
		var c net.Conn
		if c, err = p.dial(ctx, netip.AddrPortFrom(a, 443).String()); err == nil {
			return c, nil
		}
	}
	return nil, err
}

var tailnet = netip.MustParsePrefix("100.64.0.0/10")

func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !tailnet.Contains(a)
}

// pipe kopiert, bis die Quelle endet oder der Tunnel zu lange still ist.
func pipe(dst io.Writer, src io.Reader, conns ...net.Conn) {
	b := make([]byte, 16<<10)
	for {
		for _, c := range conns {
			c.SetDeadline(time.Now().Add(tunnelIdle))
		}
		n, err := src.Read(b)
		if n > 0 {
			if _, werr := dst.Write(b[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// ParseProxyURL: nur http://host:port, ohne Zugangsdaten.
func ParseProxyURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.Port() == "" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return nil, errors.New("push: erwartet http://host:port")
	}
	return u, nil
}
