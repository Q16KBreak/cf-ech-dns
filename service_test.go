package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/miekg/dns"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestListenAddr(t *testing.T) {
	for input, want := range map[string]string{
		"5353": ":5353", "8080": ":8080", ":5353": ":5353", "": "",
		"127.0.0.1:5353": "127.0.0.1:5353", "[::1]:8080": "[::1]:8080",
	} {
		if got := listenAddr(input); got != want {
			t.Errorf("listenAddr(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRealIP(t *testing.T) {
	proxies, err := parseProxies("10.0.0.0/24,2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ peer, h, v, want string }{
		{"10.0.1.1:89", "X-Real-Ip", "192.0.2.7", "10.0.1.1:89"},
		{"10.0.0.4:89", "X-Real-Ip", "192.0.2.7", "192.0.2.7:0"},
		{"10.0.0.4:89", "X-Real-Ip", "bad", "10.0.0.4:89"},
		{"10.0.0.4:89", "X-Real-Ip", "1.1.1.1,2.2.2.2", "10.0.0.4:89"},
		{"[2001:db8::1]:80", "X-Forwarded-For", "1.2.3.4, 192.0.2.3, 10.0.0.1", "192.0.2.3:0"},
		{"10.0.0.3:80", "Cf-Connecting-Ip", "2001:db8::2", "[2001:db8::2]:0"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = x.peer
		r.Header.Set(x.h, x.v)
		c := config{header: x.h, proxies: proxies, recursive: true}
		if got := c.client(r); got != x.want {
			t.Errorf("%v got %s", x, got)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "xxx"} {
		if _, e := parseProxies(bad); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestRealIPRecursive(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "192.168.3.0/24")
	t.Setenv("REAL_IP_HEADER", "X-Forwarded-For")
	t.Setenv("REAL_PORT_HEADER", "X-Real-Port")
	t.Setenv("REAL_IP_RECURSIVE", "false")
	if err := os.Unsetenv("REAL_IP_RECURSIVE"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.3.20:9000"
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 192.0.2.7, 192.168.3.100")
	r.Header.Set("X-Real-Port", "52891")
	check := func(want string) {
		t.Helper()
		c, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if got := c.client(r); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
	check("192.168.3.100:52891")
	t.Setenv("REAL_IP_RECURSIVE", "true")
	check("192.0.2.7:52891")
	r.RemoteAddr = "192.0.2.2:9000"
	check(r.RemoteAddr)
	t.Setenv("REAL_IP_RECURSIVE", "invalid")
	if _, err := loadConfig(); err == nil {
		t.Fatal("accepted invalid REAL_IP_RECURSIVE")
	}
}

func TestRealPort(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "10.0.0.4")
	t.Setenv("REAL_IP_HEADER", "X-Real-IP")
	t.Setenv("REAL_PORT_HEADER", "X-Client-Port")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ peer, ip, port, want string }{
		{"10.0.0.4:89", "192.0.2.7", "52891", "192.0.2.7:52891"},
		{"10.0.0.4:89", "2001:db8::2", "65535", "[2001:db8::2]:65535"},
		{"10.0.0.5:89", "192.0.2.7", "123", "10.0.0.5:89"},
		{"10.0.0.4:89", "", "123", "10.0.0.4:89"},
		{"10.0.0.4:89", "192.0.2.7", "65536", "192.0.2.7:0"},
		{"10.0.0.4:89", "192.0.2.7", "bad", "192.0.2.7:0"},
		{"10.0.0.4:89", "192.0.2.7", "123,456", "192.0.2.7:0"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = x.peer
		r.Header.Set("X-Real-IP", x.ip)
		r.Header.Set("X-Client-Port", x.port)
		if got := c.client(r); got != x.want {
			t.Errorf("%v got %s", x, got)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.4:89"
	r.Header.Set("X-Real-IP", "192.0.2.7")
	r.Header.Add("X-Client-Port", "123")
	r.Header.Add("X-Client-Port", "456")
	if got := c.client(r); got != "192.0.2.7:0" {
		t.Fatal(got)
	}
}

type mock func(*http.Request) (*http.Response, error)

func (f mock) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDoHAndFailover(t *testing.T) {
	s := &service{c: config{path: "/dns-query"}}
	q := new(dns.Msg).SetQuestion("dns.google.", dns.TypeA)
	q.Id = 123
	wire, _ := q.Pack()
	bad := &edge{client: &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })}}
	good := &edge{client: &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		m := new(dns.Msg)
		if m.Unpack(b) != nil || m.Id != 0 || r.URL.Host != host || r.Header.Get("X-Real-IP") != "" {
			t.Fatal("invalid upstream request")
		}
		a := new(dns.Msg).SetReply(m)
		out, _ := a.Pack()
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {media}}, Body: io.NopCloser(bytes.NewReader(out))}, nil
	})}}
	s.active.Store(&pool{[]*edge{bad, good}})
	for _, method := range []string{"GET", "POST", "GET"} {
		url := "/dns-query"
		if method == "GET" {
			url += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		}
		r := httptest.NewRequest(method, url, bytes.NewReader(wire))
		r.Header.Set("Content-Type", media)
		r.Header.Set("X-Real-IP", "192.0.2.7")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		ans := new(dns.Msg)
		if w.Code != 200 || ans.Unpack(w.Body.Bytes()) != nil || ans.Id != 123 || ans.Rcode != 0 {
			t.Fatal(w.Code, ans)
		}
	}
	if !bad.down() || !s.ready() {
		t.Fatal("failover")
	}
	good.failures.Store(3)
	if s.ready() {
		t.Fatal("not healthy")
	}
	if s.handle(context.Background(), q, "test", "udp", len(wire)).Rcode != dns.RcodeServerFailure {
		t.Fatal("fail closed")
	}
	for _, x := range []struct {
		method, path string
		code         int
	}{{"GET", "/readyz", 503}, {"GET", "/healthz", 200}, {"GET", "/dns-query?dns=bad", 400}, {"POST", "/dns-query", 415}, {"PUT", "/dns-query", 405}, {"GET", "/", 404}} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(x.method, x.path, nil))
		if w.Code != x.code {
			t.Fatal(x, w.Code)
		}
	}
}
func TestECHRejection(t *testing.T) {
	for _, mode := range []string{"retry", "bootstrap", "rejected twice", "update failed"} {
		t.Run(mode, func(t *testing.T) {
			s := &service{updates: make(chan *retryEvent, 1)}
			q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
			var configs []byte
			if mode != "bootstrap" {
				configs = []byte("retry")
			}
			calls := 0
			e := &edge{client: &http.Client{Transport: mock(func(*http.Request) (*http.Response, error) {
				calls++
				if calls == 1 || mode == "rejected twice" {
					return nil, fmt.Errorf("handshake: %w", &tls.ECHRejectionError{RetryConfigList: configs})
				}
				a := new(dns.Msg).SetReply(q)
				a.Id = 0
				b, _ := a.Pack()
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {media}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
			})}}
			s.active.Store(&pool{[]*edge{e}})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() { _, err := s.resolve(ctx, q); result <- err }()
			select {
			case ev := <-s.updates:
				if !bytes.Equal(ev.configs, configs) {
					t.Fatal("unexpected retry list")
				}
				if mode == "update failed" {
					ev.err = errors.New("failed to authenticate")
				}
				close(ev.done)
				s.pending.Store(nil)
			case <-ctx.Done():
				t.Fatal("no update requested")
			}
			err := <-result
			wantCalls := 2
			if mode == "update failed" {
				wantCalls = 1
			}
			wantErr := mode == "rejected twice" || mode == "update failed"
			if (err != nil) != wantErr || calls != wantCalls || e.failures.Load() != 0 || len(s.updates) > 0 {
				t.Fatalf("err=%v calls=%d failures=%d", err, calls, e.failures.Load())
			}
		})
	}
}

func TestPassiveHealth(t *testing.T) {
	s := &service{c: config{size: 1}, wake: make(chan struct{}, 1)}
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	calls := 0
	e := &edge{client: &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls != 3 && calls != 7 {
			return nil, io.ErrUnexpectedEOF
		}
		answer := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		answer.Id = 0
		b, _ := answer.Pack()
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {media}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
	})}}
	all := []*edge{e}
	for _, want := range []uint32{1, 2, 0, 1, 2, 3} {
		s.publish(all)
		_, _ = s.resolve(context.Background(), q)
		if e.failures.Load() != want || e.down() != (want == 3) {
			t.Fatalf("call %d: failures=%d", calls, e.failures.Load())
		}
	}
	backup := &edge{}
	s.publish([]*edge{e, backup})
	if s.active.Load().edges[0] != backup {
		t.Fatal("backup not promoted")
	}
	s.publish(all)
	_, _ = s.resolve(context.Background(), q)
	if calls != 6 || s.ready() {
		t.Fatal("unexpected request during cooldown")
	}
	s.retryAt.Store(1)
	if _, err := s.resolve(context.Background(), q); err != nil || !s.ready() {
		t.Fatal("passive recovery failed", err)
	}
}

func TestCFSTOnOutage(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "mock-cfst")
	input := filepath.Join(dir, "ip.txt")
	output := filepath.Join(dir, "result.csv")
	// The shell is only used in the test builder, not the runtime image.
	script := `#!/bin/sh
[ "$3 $4 $5 $6 $7 $8 $9" = "-tp 443 -dd -tl 250 -tlr 0" ] || exit 2
[ "$1" = -f ] || exit 3
input=$2
shift 9
[ "$1 $2 $3 $4 $5" = "-httping -url https://cp.cloudflare.com/generate_204 -httping-code 204" ] || exit 5
shift 5
[ "$1" = -o ] || exit 4
cat "$input" > "$2"
`
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, []byte("172.64.229.186,10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CFST_ENABLED", "true")
	t.Setenv("CFST_BIN", bin)
	t.Setenv("CFST_IP_FILE", input)
	t.Setenv("CFST_MAX_LATENCY", "250")
	cfg, err := loadCFST()
	if err != nil {
		t.Fatal(err)
	}
	s := &service{c: config{cfst: cfg, csv: output}}
	a, b := &edge{}, &edge{}
	s.active.Store(&pool{[]*edge{a, b}})
	ctx := context.Background()
	a.failures.Store(3)
	if s.startCFST(ctx) != nil {
		t.Fatal("partial outage started CFST")
	}
	b.failures.Store(3)
	done := s.startCFST(ctx)
	if done == nil {
		t.Fatal("no CFST on total failure")
	}
	if s.startCFST(ctx) != nil {
		t.Fatal("overlapping CFST")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s.startCFST(ctx) != nil {
		t.Fatal("duplicate CFST in same outage")
	}
	if err := os.WriteFile(input, []byte("IP,latency\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.run(ctx, output); err == nil {
		t.Fatal("accepted empty CSV")
	}
	if b, err := os.ReadFile(output); err != nil || string(b) != "172.64.229.186,10\n" {
		t.Fatalf("lost CSV: %q %v", b, err)
	}
	t.Setenv("CFST_URL", "http://example.org")
	if _, err := loadCFST(); err == nil {
		t.Fatal("accepted plaintext HTTP endpoint")
	}
	t.Setenv("CFST_MODE", "tcp")
	tcp, err := loadCFST()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nshift 9\n[ \"$1\" = -o ] && echo 172.64.229.186,10 > \"$2\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := tcp.run(ctx, output); err != nil {
		t.Fatal(err)
	}
}

func TestStartupSources(t *testing.T) {
	dir := t.TempDir()
	c := config{state: filepath.Join(dir, "state.json"), csv: filepath.Join(dir, "result.csv"), limit: 1}
	if _, err := startupState(c); err == nil {
		t.Fatal("accepted empty configuration")
	}
	c.cfst = &cfstConfig{}
	if _, err := startupState(c); err != nil {
		t.Fatal(err)
	}
	c.cfst = nil
	if err := save(c.state, snapshot{IPs: []string{"1.1.1.1"}}); err != nil {
		t.Fatal(err)
	}
	state, err := startupState(c)
	if err != nil {
		t.Fatal(err)
	}
	c.state = ""
	if err := os.WriteFile(c.csv, []byte("104.16.248.249,10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := startupState(c); err != nil {
		t.Fatal(err)
	}
	c.seeds = []string{"1.0.0.1"}
	if got := orderedCandidates(c, state.IPs, true); !slices.Equal(got, []string{"1.1.1.1", "1.0.0.1", "104.16.248.249"}) {
		t.Fatal(got)
	}
}

func TestCandidates(t *testing.T) {
	dir := t.TempDir()
	c := config{csv: filepath.Join(dir, "result.csv"), limit: 2, seeds: []string{"1.1.1.1"}}
	if err := os.WriteFile(c.csv, []byte("IP,latency\n127.0.0.1,0\n10.1.1.1,1\n104.16.248.249,2\n104.16.248.249,3\n104.16.249.249,4\n8.8.8.8,5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := candidates(c, nil); !slices.Equal(got, []string{"104.16.248.249", "104.16.249.249", "1.1.1.1"}) {
		t.Fatal(got)
	}
	if err := os.WriteFile(c.csv, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := candidates(c, []string{"172.64.229.186"}); len(got) != 2 {
		t.Fatal(got)
	}
}
