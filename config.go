package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

type config struct {
	cfst                                        *cfstConfig
	portHeader                                  string
	dnsAddr, httpAddr, path, header, csv, state string
	proxies                                     []netip.Prefix
	seeds                                       []string
	timeout                                     time.Duration
	limit, size                                 int
	logs                                        bool
	recursive                                   bool
}

func env(key, fallback string) string {
	if s, ok := os.LookupEnv(key); ok {
		return strings.TrimSpace(s)
	}
	return fallback
}
func list(s string) []string { return strings.Fields(strings.ReplaceAll(s, ",", " ")) }
func parseProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range list(s) {
		if a, e := netip.ParseAddr(item); e == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, e := netip.ParsePrefix(item)
		if e != nil || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted TRUSTED_PROXIES: %q", item)
		}
		out = append(out, p)
	}
	return out, nil
}
func validIP(ip string) bool {
	a, e := netip.ParseAddr(ip)
	return e == nil && a.IsGlobalUnicast() && !a.Unmap().IsPrivate() && a.Zone() == ""
}
func listenAddr(value string) string {
	if value != "" && strings.Trim(value, "0123456789") == "" {
		return ":" + value
	}
	return value
}

func loadConfig() (config, error) {
	c := config{
		dnsAddr:  listenAddr(env("DNS_LISTEN", "5353")),
		httpAddr: listenAddr(env("HTTP_LISTEN", "8080")),
		path:     env("DOH_PATH", "/dns-query"),
		header:   http.CanonicalHeaderKey(env("REAL_IP_HEADER", "X-Real-IP")),
		csv:      env("CFST_CSV", "/input/result.csv"),
		state:    env("STATE_FILE", "/data/state.json"),
		seeds:    list(env("EDGE_IPS", "")),
	}
	c.portHeader = http.CanonicalHeaderKey(env("REAL_PORT_HEADER", "X-Real-Port"))
	if c.dnsAddr == "" && c.httpAddr == "" {
		return c, fmt.Errorf("enable DNS_LISTEN or HTTP_LISTEN")
	}
	if !strings.HasPrefix(c.path, "/") || c.path == "/healthz" || c.path == "/readyz" {
		return c, fmt.Errorf("invalid DOH_PATH")
	}
	if c.header != "X-Real-Ip" && c.header != "X-Forwarded-For" && c.header != "Cf-Connecting-Ip" {
		return c, fmt.Errorf("invalid REAL_IP_HEADER")
	}
	for _, ip := range c.seeds {
		if !validIP(ip) {
			return c, fmt.Errorf("invalid EDGE_IPS address: %s", ip)
		}
	}
	var err error
	if c.cfst, err = loadCFST(); err != nil {
		return c, err
	}
	if c.cfst != nil {
		c.csv = env("CFST_CSV", "/data/result.csv")
		if c.csv == "" || c.csv == c.state || c.csv == c.cfst.bin || c.csv == c.cfst.input {
			return c, fmt.Errorf("CFST_CSV must be a separate writable output file")
		}
	}
	if c.proxies, err = parseProxies(env("TRUSTED_PROXIES", "")); err != nil {
		return c, err
	}
	if c.recursive, err = strconv.ParseBool(env("REAL_IP_RECURSIVE", "false")); err != nil {
		return c, fmt.Errorf("REAL_IP_RECURSIVE: %w", err)
	}
	if c.logs, err = strconv.ParseBool(env("QUERY_LOG", "true")); err != nil {
		return c, err
	}
	c.timeout, err = time.ParseDuration(env("TIMEOUT", "4s"))
	if err != nil || c.timeout < time.Second {
		return c, fmt.Errorf("invalid TIMEOUT: use duration >=1s")
	}
	c.limit, _ = strconv.Atoi(env("CANDIDATES", "20"))
	c.size, _ = strconv.Atoi(env("POOL_SIZE", "5"))
	if c.limit < 1 || c.limit > 100 || c.size < 1 || c.size > c.limit {
		return c, fmt.Errorf("require 1 <= POOL_SIZE <= CANDIDATES <= 100")
	}
	return c, nil
}
func (c config) trusted(ip netip.Addr) bool {
	for _, p := range c.proxies {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
func (c config) client(r *http.Request) string {
	peer, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil || !c.trusted(peer.Addr()) {
		return r.RemoteAddr
	}
	values := r.Header.Values(c.header)
	if len(values) == 0 {
		return r.RemoteAddr
	}
	hops := strings.Split(strings.Join(values, ","), ",")
	if c.header != "X-Forwarded-For" && len(hops) != 1 {
		return r.RemoteAddr
	}
	// By default only the rightmost address was appended by our direct proxy.
	addr := peer.Addr().Unmap()
	for i := len(hops) - 1; i >= 0 && c.trusted(addr); i-- {
		a, e := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if e != nil || a.Zone() != "" {
			return r.RemoteAddr
		}
		addr = a.Unmap()
		if !c.recursive {
			break
		}
	}
	// Only pair a forwarded port with a successfully resolved client IP.
	var port uint16
	if c.portHeader != "" {
		if values := r.Header.Values(c.portHeader); len(values) == 1 {
			if n, err := strconv.ParseUint(strings.TrimSpace(values[0]), 10, 16); err == nil {
				port = uint16(n)
			}
		}
	}
	return netip.AddrPortFrom(addr, port).String()
}
