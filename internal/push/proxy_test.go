package push

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func proxyFor(t *testing.T, addrs ...string) (*httptest.Server, *[]string) {
	t.Helper()
	dienst := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, r.Host+" "+string(b))
	}))
	t.Cleanup(dienst.Close)
	p := NewProxy()
	dialed := &[]string{}
	p.resolve = func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	p.dial = func(_ context.Context, addr string) (net.Conn, error) {
		*dialed = append(*dialed, addr)
		return net.Dial("tcp", dienst.Listener.Addr().String())
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, dialed
}

func clientVia(t *testing.T, proxy string) *http.Client {
	t.Helper()
	u, err := ParseProxyURL(proxy)
	if err != nil {
		t.Fatal(err)
	}
	c := ProxyClient(u)
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestProxyTunnelsToPushService(t *testing.T) {
	srv, dialed := proxyFor(t, "10.0.0.5", "17.188.1.1")
	resp, err := clientVia(t, srv.URL).Post("https://web.push.apple.com/geheim", "text/plain", strings.NewReader("hallo"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 201 || string(b) != "web.push.apple.com hallo" {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "17.188.1.1:443" {
		t.Fatalf("gewählt: %v", *dialed)
	}
}

func TestProxyRefuses(t *testing.T) {
	srv, dialed := proxyFor(t, "17.188.1.1")
	for _, target := range []string{"example.com:443", "web.push.apple.com:80", "web.push.apple.com.evil.example:443",
		"127.0.0.1:443", "airlock:4113", "fcm.googleapis.com"} {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nConnection: close\r\n\r\n")
		b, _ := io.ReadAll(c)
		c.Close()
		if s := string(b); !strings.HasPrefix(s, "HTTP/1.1 403") && !strings.HasPrefix(s, "HTTP/1.1 400") {
			t.Errorf("%s: %q", target, s)
		}
	}
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(*dialed) != 0 {
		t.Fatalf("GET: %d, gewählt: %v", resp.StatusCode, *dialed)
	}
}

func TestProxyRefusesInternalAddresses(t *testing.T) {
	srv, dialed := proxyFor(t, "127.0.0.1", "172.31.77.10", "100.100.77.10", "169.254.169.254", "::1", "fd7a:115c:a1e0::1", "::ffff:10.0.0.1", "0.0.0.0")
	_, err := clientVia(t, srv.URL).Get("https://fcm.googleapis.com/x")
	if !errors.Is(err, errProxy) || !notSent(err) {
		t.Fatalf("Fehler: %v", err)
	}
	if len(*dialed) != 0 {
		t.Fatalf("gewählt: %v", *dialed)
	}
}

// Ein toter Ausgang heißt: nichts verschickt, also später noch einmal versuchen.
func TestProxyDownIsNotSent(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	_, err = clientVia(t, "http://"+addr).Get("https://fcm.googleapis.com/x")
	if err == nil || !notSent(err) {
		t.Fatalf("Fehler: %v", err)
	}
}

func TestParseProxyURL(t *testing.T) {
	for _, s := range []string{"", "https://a:1", "http://a", "http://u:p@a:1", "http://a:1/x", "http://a:1?x", "a:1", (&url.URL{Scheme: "http"}).String()} {
		if _, err := ParseProxyURL(s); err == nil {
			t.Errorf("%q angenommen", s)
		}
	}
}
