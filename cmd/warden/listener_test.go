package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func get(url string, timeout time.Duration) error {
	c := http.Client{Timeout: timeout, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func TestServeLimitsConnections(t *testing.T) {
	al := httptest.NewServer(http.NotFoundHandler())
	defer al.Close()
	cfg, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL}))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()
	defer func() { cancel(); <-done }()
	url := "http://" + ln.Addr().String() + "/api/sessions"
	if err := get(url, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	conns := make([]net.Conn, maxConns)
	for i := range conns {
		if conns[i], err = net.Dial("tcp", ln.Addr().String()); err != nil {
			t.Fatal(err)
		}
		defer conns[i].Close()
	}
	if get(url, 500*time.Millisecond) == nil {
		t.Fatal("served a connection above the limit")
	}
	for _, c := range conns[:10] {
		c.Close()
	}
	if err := get(url, 5*time.Second); err != nil {
		t.Fatal("free slot not used:", err)
	}
}

// An event stream keeps its slot for good and must go on although the limit is reached, also with the deadlines that
// http.ResponseController sets per connection.
func TestLimitKeepsStreamsAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	next := make(chan int)
	srv := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream" {
			return
		}
		rc := http.NewResponseController(w)
		for {
			if err := rc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Error(err)
			}
			if err := rc.Flush(); err != nil {
				return
			}
			select {
			case n := <-next:
				fmt.Fprintf(w, "data: %d\n", n)
			case <-r.Context().Done():
				return
			}
		}
	}))
	l := newLimitListener(ln, 2)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	base := "http://" + ln.Addr().String()
	var streams []*http.Response
	for range 2 {
		resp, err := http.Get(base + "/stream")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		streams = append(streams, resp)
	}
	if get(base+"/", 200*time.Millisecond) == nil {
		t.Fatal("served a third connection")
	}
	lines := make(chan string, 4)
	for _, s := range streams {
		go func() {
			for sc := bufio.NewScanner(s.Body); sc.Scan(); {
				lines <- sc.Text()
			}
		}()
	}
	for i := range 4 {
		next <- i
		if got := <-lines; got != fmt.Sprintf("data: %d", i) {
			t.Fatal(got)
		}
	}
	// The service must be able to stop although the limit is reached.
	srv.Close()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept hangs after Close")
	}
}
