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
	// maxTunnels limits how many connections may be open at the same time.
	maxTunnels = 32
	tunnelIdle = 2 * time.Minute
)

// errProxy: the tunnel was not established, so the push was certainly not sent.
var errProxy = errors.New("push: egress proxy did not open the connection")

// ProxyClient reaches the push services only through the egress proxy (see Proxy). Encryption still ends at the
// push service; the proxy sees only the host name.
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

// Proxy is the only way out of the Warden network: only CONNECT, only port 443, only the known push services
// and only public addresses.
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
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	out, err := p.connect(r.Context(), host)
	if err != nil {
		slog.Warn("Egress proxy: push service unreachable", "host", host, "err", err)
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
	// Otherwise the HTTP server's time limits still apply.
	in.SetDeadline(time.Time{})
	if _, err := io.WriteString(in, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	var wg sync.WaitGroup
	// When one direction ends, the tunnel ends.
	end := func() { in.Close(); out.Close() }
	wg.Go(func() { defer end(); pipe(out, buf.Reader, in, out) })
	wg.Go(func() { defer end(); pipe(in, out, in, out) })
	wg.Wait()
}

// connect resolves the name itself and dials exactly the checked address: if a name pointed inside, the host
// list would be worthless.
func (p *Proxy) connect(ctx context.Context, host string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	err = errors.New("no public address")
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

// pipe copies until the source ends or the tunnel is silent for too long.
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

// ParseProxyURL accepts only http://host:port, without credentials.
func ParseProxyURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.Port() == "" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return nil, errors.New("push: want http://host:port")
	}
	return u, nil
}
