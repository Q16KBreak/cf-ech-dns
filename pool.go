package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type snapshot struct {
	ECH []byte
	IPs []string
}
type pool struct{ edges []*edge }
type service struct {
	c             config
	active        atomic.Pointer[pool]
	wake          chan struct{}
	updates       chan *retryEvent
	pending       atomic.Pointer[retryEvent]
	retryAt       atomic.Int64
	retryIndex    atomic.Uint64
	cfstTriggered atomic.Bool
}

func (s *service) startCFST(ctx context.Context) <-chan error {
	if s.c.cfst == nil || s.ready() || !s.cfstTriggered.CompareAndSwap(false, true) {
		return nil
	}
	log.Print("[INFO] All DNS candidates failed; starting CFST")
	done := make(chan error, 1)
	go func() { done <- s.c.cfst.run(ctx, s.c.csv) }()
	return done
}

func candidates(c config, old []string) []string {
	return orderedCandidates(c, old, false)
}

func orderedCandidates(c config, old []string, startup bool) []string {
	var out []string
	seen := map[string]bool{}
	add := func(ip string) {
		if validIP(ip) && !seen[ip] {
			out = append(out, ip)
			seen[ip] = true
		}
	}
	addKnown := func() {
		for _, ip := range old {
			add(ip)
		}
		for _, ip := range c.seeds {
			add(ip)
		}
	}
	if startup {
		addKnown()
	}
	if c.csv != "" {
		f, err := os.Open(c.csv)
		if err == nil {
			defer f.Close()
			r := csv.NewReader(io.LimitReader(f, 4<<20))
			r.FieldsPerRecord = -1
			limit := len(out) + c.limit
			for len(out) < limit {
				row, err := r.Read()
				if err != nil {
					if err != io.EOF {
						log.Printf("[WARNING] CSV: %v", err)
					}
					break
				}
				add(strings.TrimSpace(strings.TrimPrefix(row[0], "\ufeff")))
			}
		} else if !os.IsNotExist(err) {
			log.Printf("[WARNING] CSV: %v", err)
		}
	}
	if !startup {
		addKnown()
	}
	return out
}

func save(path string, s snapshot) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if old, _ := os.ReadFile(path); bytes.Equal(old, b) {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *service) ready() bool {
	if p := s.active.Load(); p != nil {
		for _, e := range p.edges {
			if !e.down() {
				return true
			}
		}
	}
	return false
}
func (s *service) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Only original requests update health. CSV order supplies the latency ranking.
// Keep disabled IPs out of the active cohort until the CSV is replaced.
func (s *service) publish(all []*edge) {
	live := make([]*edge, 0, s.c.size)
	for _, e := range all {
		if !e.down() {
			live = append(live, e)
			if len(live) == s.c.size {
				break
			}
		}
	}
	if len(live) == 0 {
		live = all
		s.retryAt.CompareAndSwap(0, time.Now().Add(30*time.Second).UnixNano())
	} else {
		s.retryAt.Store(0)
		s.retryIndex.Store(0)
	}
	s.active.Store(&pool{edges: live})
}

// The pool goroutine owns all configuration changes and state-file writes.
// A client pointer identifies the generation that received the rejection.
type retryEvent struct {
	edge    *edge
	client  *http.Client
	configs []byte
	done    chan struct{}
	err     error
}

func verifiedConfig(ctx context.Context, timeout time.Duration, ip string, cfg []byte) ([]byte, error) {
	if len(cfg) == 0 {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		var err error
		cfg, err = bootstrap(attempt, ip)
		cancel()
		if err != nil {
			return nil, err
		}
	}
	if !validConfig(cfg) {
		return nil, errors.New("invalid ECH configuration")
	}
	d := tls.Dialer{Config: edgeTLS(cfg)}
	attempt, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(attempt, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	conn.Close()
	return cfg, nil
}
func validConfig(cfg []byte) bool {
	return len(cfg) >= 6 && int(cfg[0])*256+int(cfg[1]) == len(cfg)-2 && !bytes.Equal(cfg, bootstrapSeed())
}

func (s *service) update(ctx context.Context, ev *retryEvent, all []*edge, state *snapshot) error {
	// Another request may have rotated the pool during this handshake.
	if ev.client != ev.edge.httpClient() {
		return nil
	}
	if len(ev.configs) > 0 && bytes.Equal(ev.configs, state.ECH) {
		return errors.New("unchanged RetryConfigs")
	}
	cfg, err := verifiedConfig(ctx, s.c.timeout, ev.edge.ip, ev.configs)
	if err != nil {
		return err
	}
	if bytes.Equal(cfg, state.ECH) {
		return errors.New("bootstrap returned rejected configuration")
	}
	for _, e := range all {
		e.replaceClient(newEdge(e.ip, cfg, s.c.timeout))
	}
	state.ECH = cfg
	if err := save(s.c.state, *state); err != nil {
		log.Printf("[WARNING] save state: %v", err)
	}
	log.Print("[INFO] ECH configuration rotated after authenticated rejection")
	return nil
}

func (s *service) retryECH(ctx context.Context, e *edge, client *http.Client, configs []byte) error {
	if client != e.httpClient() {
		return nil
	}
	if s.updates == nil {
		return errors.New("ECH update unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.c.timeout+time.Second)
	defer cancel()
	// Share failures too: a burst of requests must not queue N bootstrap attempts.
	var ev *retryEvent
	for ev == nil {
		ev = s.pending.Load()
		if ev != nil {
			break
		}
		if client != e.httpClient() {
			return nil
		}
		next := &retryEvent{edge: e, client: client, configs: configs, done: make(chan struct{})}
		if s.pending.CompareAndSwap(nil, next) {
			ev = next
			// A single buffered slot; the pool owns the update even if the caller leaves.
			s.updates <- ev
		}
	}
	select {
	case <-ev.done:
		return ev.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func csvChanged(last, info os.FileInfo) bool {
	return info != nil && (last == nil || !os.SameFile(last, info) || !last.ModTime().Equal(info.ModTime()) || last.Size() != info.Size())
}

func startupState(c config) (snapshot, error) {
	var state snapshot
	if b, err := os.ReadFile(c.state); err == nil {
		var saved snapshot
		if json.Unmarshal(b, &saved) == nil && len(saved.IPs) <= 100 {
			state.IPs = saved.IPs
			if validConfig(saved.ECH) {
				state.ECH = saved.ECH
			}
		}
	}
	if c.cfst == nil && len(c.seeds) == 0 && len(candidates(c, state.IPs)) == 0 {
		return state, errors.New("没有可用的上游 IP。请在 compose.yaml 的 environment 中填写 EDGE_IPS，或挂载 tools/cfst 和 tools/ip.txt 并启用 CFST_ENABLED，也可提供 input/result.csv。然后运行 docker compose up -d")
	}
	return state, nil
}

func (s *service) run(ctx context.Context, state snapshot) {
	var running <-chan error
	defer func() {
		if running != nil {
			<-running
		}
	}()
	var all []*edge
	var last os.FileInfo
	var nextBootstrap time.Time
	first := true
	for ctx.Err() == nil {
		info, _ := os.Stat(s.c.csv)
		changed := first || csvChanged(last, info)
		ips := orderedCandidates(s.c, state.IPs, first)
		if changed {
			last = info
			first = false
		}
		cfg := state.ECH
		if len(ips) > 0 && len(cfg) == 0 && (changed || !time.Now().Before(nextBootstrap)) {
			for _, ip := range ips {
				b, err := verifiedConfig(ctx, s.c.timeout, ip, nil)
				if ctx.Err() != nil {
					return
				}
				if err == nil {
					cfg = b
					break
				}
			}
			if len(cfg) == 0 {
				log.Print("[WARNING] ECH bootstrap failed; waiting for demand or new candidates")
				nextBootstrap = time.Now().Add(30 * time.Second)
			}
		}
		if len(cfg) > 0 && (changed || len(all) == 0) {
			previous := map[string]*edge{}
			for _, e := range all {
				previous[e.ip] = e
			}
			all = nil
			for _, ip := range ips {
				e := previous[ip]
				if e == nil || changed && e.down() {
					e = newEdge(ip, cfg, s.c.timeout)
				} else {
					delete(previous, ip)
				}
				all = append(all, e)
			}
			for _, e := range previous {
				e.httpClient().CloseIdleConnections()
			}
			state.ECH = cfg
			log.Printf("[INFO] loaded %d ECH DoH candidates", len(all))
		}
		s.publish(all)
		if s.ready() {
			state.IPs = nil
			for _, e := range s.active.Load().edges {
				state.IPs = append(state.IPs, e.ip)
			}
			if err := save(s.c.state, state); err != nil {
				log.Printf("[WARNING] save state: %v", err)
			}
		}
		if running == nil {
			running = s.startCFST(ctx)
		}
		// Only watch local file metadata between ECH refreshes and request events.
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
				break wait
			case err := <-running:
				running = nil
				if err != nil {
					log.Printf("[WARNING] CFST failed; keeping previous CSV: %v", err)
				} else {
					log.Print("[INFO] CFST published new candidates")
				}
				break wait
			case ev := <-s.updates:
				ev.err = s.update(ctx, ev, all, &state)
				if ev.err != nil {
					log.Printf("[WARNING] ECH update failed: %v", ev.err)
				}
				close(ev.done)
				s.pending.Store(nil)
				continue
			case <-time.After(2 * time.Second):
			}
			fi, _ := os.Stat(s.c.csv)
			if csvChanged(last, fi) {
				break
			}
		}
	}
}
func (s *service) resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	p := s.active.Load()
	if p == nil || len(p.edges) == 0 {
		if p != nil {
			s.notify()
		}
		return nil, errors.New("not ready")
	}
	packet := q.Copy()
	packet.Id = 0
	b, err := packet.Pack()
	if err != nil {
		return nil, err
	}
	// Try two distinct endpoints at most; do not retry a cancelled client.
	tried := 0
	retriedECH := false
	for i, e := range p.edges {
		if e.down() {
			// When every candidate is disabled, allow one real request per cooldown.
			until := s.retryAt.Load()
			now := time.Now()
			if until == 0 || now.UnixNano() < until || uint64(i) != s.retryIndex.Load()%uint64(len(p.edges)) || !s.retryAt.CompareAndSwap(until, now.Add(30*time.Second).UnixNano()) {
				continue
			}
			s.retryIndex.Add(1)
		}
		client := e.httpClient()
		m, err := exchange(ctx, client, b, q.Question[0])
		// Go verifies the outer certificate before returning ECHRejectionError.
		var reject *tls.ECHRejectionError
		if errors.As(err, &reject) {
			if retriedECH || ctx.Err() != nil {
				return nil, err
			}
			retriedECH = true
			if err := s.retryECH(ctx, e, client, reject.RetryConfigList); err != nil {
				return nil, err
			}
			m, err = exchange(ctx, e.httpClient(), b, q.Question[0])
			if errors.As(err, &reject) {
				return nil, err
			}
		}
		if err == nil {
			// Loading a CSV alone does not establish recovery.
			s.cfstTriggered.Store(false)
			if e.failures.Swap(0) >= 3 {
				s.notify()
			}
			m.Id = q.Id
			m.Compress = true
			return m, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if e.failures.Add(1) == 3 {
			log.Printf("[WARNING] disabling %s after 3 consecutive errors: %v", e.ip, err)
			s.notify()
		}
		tried++
		if tried >= 2 {
			break
		}
	}
	return nil, errors.New("no working upstream")
}
