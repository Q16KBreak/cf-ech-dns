package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

type cfstConfig struct {
	mode, endpoint string
	code           int
	bin, input     string
	latency        int
	timeout        time.Duration
}

func loadCFST() (*cfstConfig, error) {
	enabled, err := strconv.ParseBool(env("CFST_ENABLED", "false"))
	if err != nil {
		return nil, fmt.Errorf("CFST_ENABLED: %w", err)
	}
	if !enabled {
		return nil, nil
	}
	c := &cfstConfig{bin: env("CFST_BIN", "/tools/cfst"), input: env("CFST_IP_FILE", "/tools/ip.txt")}
	c.mode = env("CFST_MODE", "http")
	switch c.mode {
	case "http":
		c.endpoint = env("CFST_URL", "https://cp.cloudflare.com/generate_204")
		u, err := url.Parse(c.endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
			return nil, errors.New("CFST_URL must be an HTTPS URL on port 443 without credentials")
		}
		c.code, err = strconv.Atoi(env("CFST_HTTP_CODE", "204"))
		if err != nil || c.code < 100 || c.code > 599 {
			return nil, errors.New("CFST_HTTP_CODE must be between 100 and 599")
		}
	case "tcp":
		// TCPing does not use the HTTP settings.
	default:
		return nil, errors.New("CFST_MODE must be http or tcp")
	}
	c.latency, err = strconv.Atoi(env("CFST_MAX_LATENCY", "250"))
	if err != nil || c.latency <= 0 {
		return nil, errors.New("invalid CFST_MAX_LATENCY")
	}
	c.timeout, err = time.ParseDuration(env("CFST_TIMEOUT", "10m"))
	if err != nil || c.timeout < time.Second {
		return nil, errors.New("invalid CFST_TIMEOUT")
	}
	if !filepath.IsAbs(c.bin) || !filepath.IsAbs(c.input) {
		return nil, errors.New("CFST_BIN and CFST_IP_FILE require absolute paths inside the container")
	}
	if _, err = exec.LookPath(c.bin); err != nil {
		return nil, fmt.Errorf("CFST_BIN: %w", err)
	}
	f, err := os.Stat(c.input)
	if err != nil || !f.Mode().IsRegular() || f.Size() == 0 {
		return nil, fmt.Errorf("missing or empty CFST_IP_FILE: %s", c.input)
	}
	return c, nil
}

func (c *cfstConfig) run(ctx context.Context, output string) error {
	tmp, err := os.CreateTemp(filepath.Dir(output), ".cfst-*.csv")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err = tmp.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	args := []string{"-f", c.input, "-tp", "443", "-dd", "-tl", strconv.Itoa(c.latency), "-tlr", "0"}
	if c.mode == "http" {
		args = append(args, "-httping", "-url", c.endpoint, "-httping-code", strconv.Itoa(c.code))
	}
	cmd := exec.CommandContext(ctx, c.bin, append(args, "-o", name)...)
	// Never pass the service environment or invoke a shell.
	cmd.Env = []string{"TMPDIR=" + filepath.Dir(output)}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stdout
	err = cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if len(candidates(config{csv: name, limit: 1}, nil)) == 0 {
		return errors.New("no usable addresses in CFST output")
	}
	return os.Rename(name, output)
}
