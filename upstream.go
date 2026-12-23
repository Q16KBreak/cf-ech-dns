package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const host = "cloudflare-dns.com"
const media = "application/dns-message"

// Synthetic ECHConfigList for requesting authenticated RetryConfigs only.
// The 32-byte placeholder must never be used for a DNS request.
func bootstrapSeed() []byte {
	config := []byte{0, 69, 0xfe, 0x0d, 0, 65, 0x3c, 0, 0x20, 0, 32}
	config = append(config, bytes.Repeat([]byte{0xff}, 32)...)
	config = append(config, 0, 4, 0, 1, 0, 1, 0, 18)
	config = append(config, "cloudflare-ech.com"...)
	return append(config, 0, 0)
}

// No user DNS packet is sent on the bootstrap connection.
func bootstrap(ctx context.Context, ip string) ([]byte, error) {
	initial := bootstrapSeed()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	client := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, EncryptedClientHelloConfigList: initial})
	err = client.HandshakeContext(ctx)
	var reject *tls.ECHRejectionError
	if err == nil {
		return nil, errors.New("seed accepted without retry configs")
	}
	if !errors.As(err, &reject) {
		return nil, err
	}
	state := client.ConnectionState()
	if len(state.VerifiedChains) == 0 || state.PeerCertificates[0].VerifyHostname("cloudflare-ech.com") != nil || len(reject.RetryConfigList) == 0 || bytes.Equal(reject.RetryConfigList, initial) {
		return nil, errors.New("missing authenticated RetryConfigs")
	}
	return reject.RetryConfigList, nil
}

type edge struct {
	ip       string
	client   *http.Client
	mu       sync.RWMutex
	failures atomic.Uint32
}

func (e *edge) down() bool { return e.failures.Load() >= 3 }

func (e *edge) httpClient() *http.Client { e.mu.RLock(); defer e.mu.RUnlock(); return e.client }
func (e *edge) replaceClient(next *edge) {
	e.mu.Lock()
	old := e.client
	e.client = next.client
	e.mu.Unlock()
	old.CloseIdleConnections()
}
func edgeTLS(ech []byte) *tls.Config {
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, EncryptedClientHelloConfigList: ech,
		VerifyConnection: func(s tls.ConnectionState) error {
			if !s.ECHAccepted || len(s.VerifiedChains) == 0 || s.NegotiatedProtocol != "h2" {
				return errors.New("require verified ECH and HTTP/2")
			}
			return nil
		}}
}
func newEdge(ip string, ech []byte, timeout time.Duration) *edge {
	t := &http.Transport{ForceAttemptHTTP2: true, MaxConnsPerHost: 4, IdleConnTimeout: 120 * time.Second, TLSHandshakeTimeout: timeout,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig: edgeTLS(ech)}
	return &edge{ip: ip, client: &http.Client{Transport: t, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func isDNS(s string) bool { m, _, err := mime.ParseMediaType(s); return err == nil && m == media }
func readDNS(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, 65536))
	if err == nil && len(b) > 65535 {
		err = errors.New("oversize DNS message")
	}
	return b, err
}
func exchange(ctx context.Context, client *http.Client, wire []byte, q dns.Question) (*dns.Msg, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+host+"/dns-query", bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", media)
	req.Header.Set("Accept", media)
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !isDNS(res.Header.Get("Content-Type")) {
		return nil, fmt.Errorf("unexpected upstream HTTP %d", res.StatusCode)
	}
	b, err := readDNS(res.Body)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	if err = m.Unpack(b); err != nil {
		return nil, err
	}
	if !m.Response || m.Id != 0 || m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 || m.Question[0].Qclass != q.Qclass || m.Question[0].Qtype != q.Qtype || !strings.EqualFold(m.Question[0].Name, q.Name) {
		return nil, errors.New("DNS response mismatch")
	}
	return m, nil
}
