package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

func valid(q *dns.Msg) bool {
	return !q.Response && q.Opcode == dns.OpcodeQuery && len(q.Question) == 1 && q.Question[0].Qtype != dns.TypeAXFR && q.Question[0].Qtype != dns.TypeIXFR && q.IsTsig() == nil
}
func payload(q *dns.Msg) (int, bool) {
	if opt := q.IsEdns0(); opt != nil {
		return max(512, int(opt.UDPSize())), opt.Do()
	}
	return 512, false
}
func (s *service) handle(ctx context.Context, q *dns.Msg, client, proto string, size int) *dns.Msg {
	start := time.Now()
	m, err := s.resolve(ctx, q)
	if err != nil {
		m = new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
	}
	udp, do := payload(q)
	if proto == "udp" {
		m.Truncate(min(udp, 1232))
	}
	if s.c.logs {
		flags := []string{"qr"}
		for _, v := range []struct {
			on   bool
			name string
		}{{m.Authoritative, "aa"}, {m.Truncated, "tc"}, {m.RecursionDesired, "rd"}, {m.RecursionAvailable, "ra"}, {m.AuthenticatedData, "ad"}, {m.CheckingDisabled, "cd"}} {
			if v.on {
				flags = append(flags, v.name)
			}
		}
		x := q.Question[0]
		log.Printf(`[INFO] %s - %d "%s %s %s %s %d %t %d" %s %s %d %.9fs`, client, q.Id, dns.Type(x.Qtype), dns.Class(x.Qclass), x.Name, proto, size, do, udp, dns.RcodeToString[m.Rcode], strings.Join(flags, ","), m.Len(), time.Since(start).Seconds())
	}
	return m
}
func (s *service) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	if !valid(q) {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeFormatError))
		return
	}
	_ = w.WriteMsg(s.handle(context.Background(), q, w.RemoteAddr().String(), w.RemoteAddr().Network(), q.Len()))
}
func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(200)
		return
	case "/readyz":
		if !s.ready() {
			http.Error(w, "not ready", 503)
			return
		}
		w.WriteHeader(200)
		return
	case s.c.path:
	default:
		http.NotFound(w, r)
		return
	}
	var b []byte
	var err error
	switch r.Method {
	case "GET":
		v := r.URL.Query()["dns"]
		if len(v) != 1 || len(v[0]) > 87380 {
			http.Error(w, "invalid dns parameter", 400)
			return
		}
		b, err = base64.RawURLEncoding.DecodeString(v[0])
	case "POST":
		if !isDNS(r.Header.Get("Content-Type")) {
			http.Error(w, "expected application/dns-message", 415)
			return
		}
		if r.ContentLength > 65535 {
			http.Error(w, "too large", 413)
			return
		}
		b, err = readDNS(r.Body)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	q := new(dns.Msg)
	if err != nil || q.Unpack(b) != nil || !valid(q) {
		http.Error(w, "invalid DNS query", 400)
		return
	}
	m := s.handle(r.Context(), q, s.c.client(r), "https", len(b))
	ans, err := m.Pack()
	if err != nil {
		http.Error(w, "pack failure", 500)
		return
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(ans)
}
func run() error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	state, err := startupState(c)
	if err != nil {
		return err
	}
	s := &service{c: c, wake: make(chan struct{}, 1), updates: make(chan *retryEvent, 1)}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	poolDone := make(chan struct{})
	go func() { defer close(poolDone); s.run(ctx, state) }()
	defer func() { stop(); <-poolDone }()
	errs := make(chan error, 3)
	var servers []*dns.Server
	if c.dnsAddr != "" {
		for _, network := range []string{"udp", "tcp"} {
			srv := &dns.Server{Addr: c.dnsAddr, Net: network, Handler: s, UDPSize: 4096}
			servers = append(servers, srv)
			go func() { errs <- srv.ListenAndServe() }()
		}
	}
	h := &http.Server{Addr: c.httpAddr, Handler: s, ReadTimeout: 8 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 5*c.timeout + 10*time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 100000}
	if c.httpAddr != "" {
		go func() { errs <- h.ListenAndServe() }()
	}
	log.Printf("[INFO] DNS=%q HTTP=%q path=%q", c.dnsAddr, c.httpAddr, c.path)
	select {
	case err := <-errs:
		return fmt.Errorf("listener: %w", err)
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.Shutdown(drain)
	for _, srv := range servers {
		_ = srv.ShutdownContext(drain)
	}
	return nil
}
func main() {
	log.SetOutput(os.Stdout)
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatalf("[ERROR] %v", err)
	}
}
