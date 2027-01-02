// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"github.com/rs/zerolog"
)

// syncBuffer is a log sink which is safe for the timer and test goroutines
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newDNSTestLogger() (*types.Logger, *syncBuffer) {
	buf := &syncBuffer{}
	logger := zerolog.New(buf).Level(zerolog.DebugLevel)
	return &types.Logger{Logger: &logger}, buf
}

// fakeLocker is an in memory certmagic.Locker: Lock blocks while the name is held
type fakeLocker struct {
	mu    sync.Mutex
	held  map[string]bool
	locks []string // names in the order they were acquired
}

func (l *fakeLocker) Lock(ctx context.Context, name string) error {
	for {
		l.mu.Lock()
		if !l.held[name] {
			if l.held == nil {
				l.held = map[string]bool{}
			}
			l.held[name] = true
			l.locks = append(l.locks, name)
			l.mu.Unlock()
			return nil
		}
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (l *fakeLocker) Unlock(_ context.Context, name string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.held[name] {
		return fmt.Errorf("lock %s is not held", name)
	}
	delete(l.held, name)
	return nil
}

func (l *fakeLocker) heldNames() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var names []string
	for name := range l.held {
		names = append(names, name)
	}
	return names
}

type dnsScriptFixture struct {
	t        *testing.T
	dir      string
	script   string
	logFile  string
	https    *types.HttpsConfig
	provider *execDNSProvider
	locker   *fakeLocker
	logs     *syncBuffer
}

// newDNSScriptFixture creates a DNS challenge script which appends its
// arguments to a log file and then runs the given body
func newDNSScriptFixture(t *testing.T, body string) *dnsScriptFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the test script is a shell script")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &dnsScriptFixture{
		t:       t,
		dir:     dir,
		script:  filepath.Join(dir, "dns-hook.sh"),
		logFile: filepath.Join(dir, "calls.log"),
		locker:  &fakeLocker{},
	}
	f.writeScript(body)
	f.https = &types.HttpsConfig{
		ServiceEmail:        "admin@example.com",
		DNSChallengeScript:  f.script,
		DNSChallengeDomains: []string{"example.com", "*.example.com"},
	}
	return f
}

func (f *dnsScriptFixture) writeScript(body string) {
	f.t.Helper()
	script := "#!/bin/sh\necho \"$@\" >> '" + f.logFile + "'\n" + body + "\n"
	if err := os.WriteFile(f.script, []byte(script), 0700); err != nil {
		f.t.Fatal(err)
	}
}

// load validates the config and creates the provider
func (f *dnsScriptFixture) load() *execDNSProvider {
	f.t.Helper()
	settings, err := loadDNSChallengeSettings(f.https)
	if err != nil {
		f.t.Fatalf("loadDNSChallengeSettings failed: %v", err)
	}
	var logger *types.Logger
	logger, f.logs = newDNSTestLogger()
	f.provider = newExecDNSProvider(logger, settings, f.locker)
	return f.provider
}

func (f *dnsScriptFixture) calls() []string {
	data, err := os.ReadFile(f.logFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func txtRecord(name, value string) []libdns.Record {
	return []libdns.Record{libdns.RR{Type: "TXT", Name: name, Data: value}}
}

const testDNSValue = "ZjhzLSa8M596HHOwd5wtJ5iAN124XIXVB2ebV6hnoxg"

func TestDNSChallengeSettings(t *testing.T) {
	f := newDNSScriptFixture(t, "")
	settings, err := loadDNSChallengeSettings(f.https)
	if err != nil {
		t.Fatal(err)
	}
	if settings.scriptPath != f.script || settings.scriptTimeout != dnsDefaultScriptTimeout ||
		settings.propagationTimeout != dnsDefaultPropagation || settings.propagationDelay != 0 {
		t.Errorf("unexpected default settings %+v", settings)
	}
	if strings.Join(settings.domains, ",") != "example.com,*.example.com" {
		t.Errorf("unexpected domains %v", settings.domains)
	}

	tests := []struct {
		name    string
		change  func(cfg *types.HttpsConfig)
		wantErr string
	}{
		{"acme disabled", func(c *types.HttpsConfig) { c.ServiceEmail = "" }, "requires ACME"},
		{"acme ca url only", func(c *types.HttpsConfig) { c.ServiceEmail = ""; c.ACMECAUrl = "https://ca.example/dir" }, ""},
		{"http challenge", func(c *types.HttpsConfig) { c.EnableHTTPChallenge = true }, "enable_http_challenge"},
		{"relative path", func(c *types.HttpsConfig) { c.DNSChallengeScript = "dns-hook.sh" }, "absolute path"},
		{"missing script", func(c *types.HttpsConfig) { c.DNSChallengeScript = "/nonexistent/dns-hook.sh" }, "no such file"},
		{"no domains", func(c *types.HttpsConfig) { c.DNSChallengeDomains = nil }, "no certificate would be obtained"},
		{"no domains on demand", func(c *types.HttpsConfig) { c.DNSChallengeDomains = nil; c.DNSChallengeOnDemand = true }, ""},
		{"duplicates and case", func(c *types.HttpsConfig) { c.DNSChallengeDomains = []string{"Example.com", "example.com "} }, ""},
		{"bad domain", func(c *types.HttpsConfig) { c.DNSChallengeDomains = []string{"exa mple.com"} }, "invalid https dns_challenge_domains"},
		{"inner wildcard", func(c *types.HttpsConfig) { c.DNSChallengeDomains = []string{"a.*.example.com"} }, "invalid https dns_challenge_domains"},
		{"ip address", func(c *types.HttpsConfig) { c.DNSChallengeDomains = []string{"192.168.1.10"} }, "invalid https dns_challenge_domains"},
		{"flag like domain", func(c *types.HttpsConfig) { c.DNSChallengeDomains = []string{"-x.example.com"} }, "invalid https dns_challenge_domains"},
		{"bad script timeout", func(c *types.HttpsConfig) { c.DNSChallengeScriptTimeout = "abc" }, "dns_challenge_script_timeout"},
		{"zero script timeout", func(c *types.HttpsConfig) { c.DNSChallengeScriptTimeout = "0s" }, "more than zero"},
		{"negative delay", func(c *types.HttpsConfig) { c.DNSPropagationDelay = "-5s" }, "dns_propagation_delay"},
		{"propagation skip", func(c *types.HttpsConfig) { c.DNSPropagationTimeout = "-1" }, ""},
		{"bad env name", func(c *types.HttpsConfig) { c.DNSChallengeEnv = map[string]string{"A=B": "x"} }, "dns_challenge_env"},
		{"reserved env name", func(c *types.HttpsConfig) { c.DNSChallengeEnv = map[string]string{"OPENRUN_DNS_FQDN": "x"} }, "dns_challenge_env"},
		{"bad override domain", func(c *types.HttpsConfig) { c.DNSChallengeOverrideDomain = "a/b" }, "dns_challenge_override_domain"},
		{"override domain", func(c *types.HttpsConfig) { c.DNSChallengeOverrideDomain = "Chal.Acme.Example.net." }, ""},
	}
	for _, tc := range tests {
		cfg := *f.https
		tc.change(&cfg)
		settings, err := loadDNSChallengeSettings(&cfg)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.wantErr)
		}
		if tc.name == "propagation skip" && err == nil && settings.propagationTimeout != -1 {
			t.Errorf("propagation timeout = %v, want -1", settings.propagationTimeout)
		}
		if tc.name == "duplicates and case" && err == nil && strings.Join(settings.domains, ",") != "example.com" {
			t.Errorf("domains = %v, want one lowercased entry", settings.domains)
		}
		if tc.name == "override domain" && err == nil && settings.overrideDomain != "chal.acme.example.net" {
			t.Errorf("override domain = %q", settings.overrideDomain)
		}
	}
}

// The script and the directories above it must not be writable by group or
// others, also when they are owned by root or the server user
func TestDNSScriptPathChecks(t *testing.T) {
	f := newDNSScriptFixture(t, "")

	expectErr := func(what, want string) {
		t.Helper()
		if _, err := loadDNSChallengeSettings(f.https); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", what, err, want)
		}
	}

	for _, mode := range []os.FileMode{0720, 0702, 0777} {
		if err := os.Chmod(f.script, mode); err != nil {
			t.Fatal(err)
		}
		expectErr(fmt.Sprintf("script mode %o", mode), "writable by group or others")
	}
	if err := os.Chmod(f.script, 0600); err != nil {
		t.Fatal(err)
	}
	expectErr("script not executable", "not executable")
	if err := os.Chmod(f.script, 0755); err != nil {
		t.Fatal(err)
	}

	// Writable parent directory: the script could be replaced by a rename
	if err := os.Chmod(f.dir, 0777); err != nil {
		t.Fatal(err)
	}
	expectErr("writable directory", "is writable by group or others")
	// With the sticky bit, entries can be replaced by their owner only
	if err := os.Chmod(f.dir, 0777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDNSChallengeSettings(f.https); err != nil {
		t.Errorf("sticky directory should be accepted: %v", err)
	}
	if err := os.Chmod(f.dir, 0700); err != nil {
		t.Fatal(err)
	}

	// A directory in place of the script
	f.https.DNSChallengeScript = f.dir
	expectErr("directory as script", "not a regular file")

	// A symlink is resolved, the checks and the pin apply to its target
	link := filepath.Join(f.dir, "link.sh")
	if err := os.Symlink(f.script, link); err != nil {
		t.Fatal(err)
	}
	f.https.DNSChallengeScript = link
	settings, err := loadDNSChallengeSettings(f.https)
	if err != nil || settings.scriptPath != f.script {
		t.Errorf("symlink not resolved: %v %v", settings, err)
	}

	// A symlink in a directory which others can write to could be pointed
	// at another file, also when its current target passes the checks
	linkDir := filepath.Join(f.dir, "links")
	if err := os.Mkdir(linkDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(linkDir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.script, filepath.Join(linkDir, "link.sh")); err != nil {
		t.Fatal(err)
	}
	f.https.DNSChallengeScript = filepath.Join(linkDir, "link.sh")
	expectErr("symlink in a writable directory", "is writable by group or others")
}

// The script is run with the fixed argument layout, without the server env
func TestDNSScriptRun(t *testing.T) {
	f := newDNSScriptFixture(t, `env > "$(dirname "$0")/env.log" 2>/dev/null || env > env.log`)
	t.Setenv("OPENRUN_TEST_SERVER_SECRET", "server-secret-value")
	// PATH is also in the base env of the script: the configured value is the one used
	customPath := "/opt/dns-tools/bin:" + os.Getenv("PATH")
	f.https.DNSChallengeEnv = map[string]string{"DNS_TOKEN": "token-value", "PATH": customPath}
	provider := f.load()

	recs, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue))
	if err != nil || len(recs) != 1 {
		t.Fatalf("AppendRecords failed: %v", err)
	}
	if held := f.locker.heldNames(); len(held) != 1 || held[0] != "dns_challenge__acme-challenge.example.com" {
		t.Errorf("record lock not held after present: %v", held)
	}
	if _, err := provider.DeleteRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue)); err != nil {
		t.Fatalf("DeleteRecords failed: %v", err)
	}
	if held := f.locker.heldNames(); len(held) != 0 {
		t.Errorf("record lock held after cleanup: %v", held)
	}

	want := []string{
		"present _acme-challenge.example.com. " + testDNSValue,
		"cleanup _acme-challenge.example.com. " + testDNSValue,
	}
	if calls := f.calls(); strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Errorf("script calls = %q, want %q", calls, want)
	}

	envData, err := os.ReadFile(filepath.Join(f.dir, "env.log"))
	if err != nil {
		t.Fatal(err)
	}
	env := string(envData)
	for _, wantVar := range []string{
		"DNS_TOKEN=token-value",
		"OPENRUN_DNS_ACTION=cleanup",
		"OPENRUN_DNS_FQDN=_acme-challenge.example.com.",
		"OPENRUN_DNS_VALUE=" + testDNSValue,
		"OPENRUN_DNS_ZONE=example.com.",
		"PATH=" + customPath,
	} {
		if !strings.Contains(env, wantVar) {
			t.Errorf("script env is missing %s", wantVar)
		}
	}
	if count := strings.Count(env, "\nPATH=") + strings.Count(env[:5], "PATH="); count != 1 {
		t.Errorf("script env has %d PATH entries, want 1", count)
	}
	if strings.Contains(env, "OPENRUN_TEST_SERVER_SECRET") {
		t.Errorf("the server env was passed to the script")
	}

	// The zone apex as the record name (relative name @) and a subdomain record
	f.provider.settings.overrideDomain = "chal.example.net"
	for name, zone := range map[string]string{"@": "chal.example.net.", "_acme-challenge.app": "example.com."} {
		if _, err := provider.AppendRecords(context.Background(), zone, txtRecord(name, testDNSValue)); err != nil {
			t.Errorf("AppendRecords(%s, %s) failed: %v", name, zone, err)
		}
	}
	calls := strings.Join(f.calls(), "|")
	for _, wantCall := range []string{"present chal.example.net. ", "present _acme-challenge.app.example.com. "} {
		if !strings.Contains(calls, wantCall) {
			t.Errorf("script calls %q do not have %q", calls, wantCall)
		}
	}
}

// Record names and values which are not a DNS challenge are not passed to the script
func TestDNSChallengeRecordValidation(t *testing.T) {
	f := newDNSScriptFixture(t, "")
	provider := f.load()

	tests := []struct {
		zone string
		rec  libdns.RR
	}{
		{"example.com.", libdns.RR{Type: "A", Name: "_acme-challenge", Data: testDNSValue}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "www", Data: testDNSValue}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "@", Data: testDNSValue}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "a b"}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "$(id)"}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: ""}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "_acme-challenge.a b", Data: testDNSValue}},
		{"example.com.", libdns.RR{Type: "TXT", Name: "_acme-challenge.-x", Data: testDNSValue}},
		{"evil/../x.", libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: testDNSValue}},
	}
	for _, tc := range tests {
		if _, err := provider.AppendRecords(context.Background(), tc.zone, []libdns.Record{tc.rec}); err == nil {
			t.Errorf("AppendRecords(%s, %+v) was accepted", tc.zone, tc.rec)
		}
		if _, err := provider.DeleteRecords(context.Background(), tc.zone, []libdns.Record{tc.rec}); err == nil {
			t.Errorf("DeleteRecords(%s, %+v) was accepted", tc.zone, tc.rec)
		}
	}
	if calls := f.calls(); len(calls) != 0 {
		t.Errorf("script was run for invalid records: %q", calls)
	}
	if held := f.locker.heldNames(); len(held) != 0 {
		t.Errorf("locks held for invalid records: %v", held)
	}
}

// A script which changes after server start, directly or through a symlink,
// is not run
func TestDNSScriptPinned(t *testing.T) {
	f := newDNSScriptFixture(t, "")
	target := f.script
	link := filepath.Join(f.dir, "link.sh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f.https.DNSChallengeScript = link
	provider := f.load()

	present := func() error {
		_, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue))
		if err == nil {
			_, err = provider.DeleteRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue))
		}
		return err
	}
	if err := present(); err != nil {
		t.Fatalf("unchanged script failed: %v", err)
	}

	// The symlink is pointed at another script: the pinned target is still the one which is run
	other := filepath.Join(f.dir, "other.sh")
	if err := os.WriteFile(other, []byte("#!/bin/sh\ntouch '"+filepath.Join(f.dir, "other-ran")+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if err := present(); err != nil {
		t.Fatalf("pinned script failed after symlink change: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "other-ran")); err == nil {
		t.Fatal("the script the symlink was changed to was run")
	}

	// The pinned file is changed: not run, and the record lock is released
	callsBefore := len(f.calls())
	f.writeScript("touch '" + filepath.Join(f.dir, "changed-ran") + "'")
	err := present()
	if err == nil || !strings.Contains(err.Error(), "has changed since the server was started") {
		t.Fatalf("changed script error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(f.dir, "changed-ran")); statErr == nil || len(f.calls()) != callsBefore {
		t.Fatal("the changed script was run")
	}
	if held := f.locker.heldNames(); len(held) != 0 {
		t.Errorf("record lock held after a failed present: %v", held)
	}
}

// A script which runs over the timeout is killed, with its child processes
func TestDNSScriptTimeout(t *testing.T) {
	f := newDNSScriptFixture(t, "")
	pidFile := filepath.Join(f.dir, "child.pid")
	f.writeScript("sleep 60 &\necho $! > '" + pidFile + "'\nwait")
	f.https.DNSChallengeScriptTimeout = "500ms"
	provider := f.load()

	start := time.Now()
	_, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue))
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("error = %v, want a timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("timeout took %s", elapsed)
	}
	if held := f.locker.heldNames(); len(held) != 0 {
		t.Errorf("record lock held after a timed out present: %v", held)
	}

	pidData, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for system.ProcessExists(pid) {
		if time.Now().After(deadline) {
			if process, err := os.FindProcess(pid); err == nil {
				_ = process.Kill()
			}
			t.Fatalf("child process %d of the script is still running after the timeout", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The output of the script, which can have its credentials, is logged only
// with dns_challenge_log_output
func TestDNSScriptOutputNotLogged(t *testing.T) {
	const sentinel = "SENTINEL-dns-api-token-12345"
	body := "echo 'token is " + sentinel + "'\necho 'stderr " + sentinel + "' >&2\nexit 3"

	f := newDNSScriptFixture(t, body)
	provider := f.load()
	_, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue))
	if err == nil {
		t.Fatal("expected the failing script to fail the present")
	}
	if strings.Contains(err.Error(), sentinel) || strings.Contains(f.logs.String(), sentinel) {
		t.Errorf("script output is in the error or the log: %v\n%s", err, f.logs.String())
	}
	for _, want := range []string{"DNS challenge script run", `"action":"present"`, "_acme-challenge.example.com.", "exit status 3"} {
		if !strings.Contains(f.logs.String(), want) {
			t.Errorf("log is missing %q: %s", want, f.logs.String())
		}
	}

	// A failed cleanup is an error for certmagic to log, the lock is released
	if _, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue)); err == nil {
		t.Fatal("expected failure")
	}

	f.https.DNSChallengeLogOutput = true
	provider = f.load()
	if _, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue)); err == nil {
		t.Fatal("expected the failing script to fail the present")
	}
	if !strings.Contains(f.logs.String(), sentinel) {
		t.Errorf("script output is not logged with dns_challenge_log_output: %s", f.logs.String())
	}

	// The logged output is capped
	f.writeScript("head -c 200000 /dev/zero | tr '\\0' 'x'")
	provider = f.load()
	if _, err := provider.AppendRecords(context.Background(), "example.com.", txtRecord("_acme-challenge", testDNSValue)); err != nil {
		t.Fatal(err)
	}
	if size := len(f.logs.String()); size > dnsScriptOutputLimit+2000 {
		t.Errorf("logged output is not capped: %d bytes", size)
	}
}

// Two challenges for one record name (example.com and *.example.com) do not
// overlap, also from two providers sharing the lock storage (two servers).
// Challenges for different record names are not held up
func TestDNSChallengeRecordLock(t *testing.T) {
	f := newDNSScriptFixture(t, "")
	first := f.load()
	logger, _ := newDNSTestLogger()
	second := newExecDNSProvider(logger, first.settings, f.locker)

	ctx := context.Background()
	if _, err := first.AppendRecords(ctx, "example.com.", txtRecord("_acme-challenge", "value-apex")); err != nil {
		t.Fatal(err)
	}

	// Another record name goes ahead
	if _, err := second.AppendRecords(ctx, "example.org.", txtRecord("_acme-challenge", "value-other")); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := second.AppendRecords(ctx, "example.com.", txtRecord("_acme-challenge", "value-wildcard"))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("second present for the record name did not wait for the cleanup: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if calls := strings.Join(f.calls(), "|"); strings.Contains(calls, "value-wildcard") {
		t.Fatalf("second present ran before the cleanup: %s", calls)
	}

	if _, err := first.DeleteRecords(ctx, "example.com.", txtRecord("_acme-challenge", "value-apex")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second present did not run after the cleanup")
	}
	if _, err := second.DeleteRecords(ctx, "example.com.", txtRecord("_acme-challenge", "value-wildcard")); err != nil {
		t.Fatal(err)
	}
	if _, err := second.DeleteRecords(ctx, "example.org.", txtRecord("_acme-challenge", "value-other")); err != nil {
		t.Fatal(err)
	}

	var sameRecord []string
	for _, call := range f.calls() {
		if strings.Contains(call, " _acme-challenge.example.com. ") {
			sameRecord = append(sameRecord, call)
		}
	}
	want := []string{
		"present _acme-challenge.example.com. value-apex",
		"cleanup _acme-challenge.example.com. value-apex",
		"present _acme-challenge.example.com. value-wildcard",
		"cleanup _acme-challenge.example.com. value-wildcard",
	}
	if strings.Join(sameRecord, "|") != strings.Join(want, "|") {
		t.Errorf("calls for the record = %q, want %q", sameRecord, want)
	}
	if held := f.locker.heldNames(); len(held) != 0 {
		t.Errorf("locks still held: %v", held)
	}

	// A present whose context ends while waiting for the lock does not run the script
	if _, err := first.AppendRecords(ctx, "example.com.", txtRecord("_acme-challenge", "value-held")); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := second.AppendRecords(waitCtx, "example.com.", txtRecord("_acme-challenge", "value-cancelled")); err == nil {
		t.Error("present with a done context was not refused")
	}
	if strings.Contains(strings.Join(f.calls(), "|"), "value-cancelled") {
		t.Error("script ran for a present which did not get the lock")
	}
}

// testCA signs certs for the fake issuer and for certs put in the storage
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"DNS Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) sign(names []string, pub any, notAfter time.Time) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, pub, ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// fakeIssuer is a certmagic issuer which signs with the test CA
type fakeIssuer struct {
	ca     *testCA
	mu     sync.Mutex
	issued []string
}

func (i *fakeIssuer) IssuerKey() string { return "dns-test-issuer" }

func (i *fakeIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	certPEM, err := i.ca.sign(csr.DNSNames, csr.PublicKey, time.Now().Add(12*time.Hour))
	if err != nil {
		return nil, err
	}
	i.mu.Lock()
	i.issued = append(i.issued, csr.DNSNames...)
	i.mu.Unlock()
	return &certmagic.IssuedCertificate{Certificate: certPEM}, nil
}

func (i *fakeIssuer) issuedNames() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.issued...)
}

// countingStorage counts the loads from the cert storage
type countingStorage struct {
	certmagic.Storage
	mu    sync.Mutex
	loads map[string]int
	fail  bool // loads fail, like a database which is down
}

func (s *countingStorage) Load(ctx context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	s.loads[key]++
	fail := s.fail
	s.mu.Unlock()
	if fail {
		return nil, fmt.Errorf("storage is down")
	}
	return s.Storage.Load(ctx, key)
}

func (s *countingStorage) setFail(fail bool) {
	s.mu.Lock()
	s.fail = fail
	s.mu.Unlock()
}

func (s *countingStorage) loadCount(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loads[key]
}

type dnsModeFixture struct {
	t       *testing.T
	certs   *dnsModeCerts
	https   *types.HttpsConfig
	issuer  *fakeIssuer
	storage *countingStorage
	logs    *syncBuffer
	ca      *testCA
	cache   *certmagic.Cache
}

func newDNSModeFixture(t *testing.T, served []string, onDemand bool) *dnsModeFixture {
	t.Helper()
	root := t.TempDir()
	f := &dnsModeFixture{t: t, ca: newTestCA(t)}
	f.issuer = &fakeIssuer{ca: f.ca}
	f.storage = &countingStorage{Storage: &certmagic.FileStorage{Path: filepath.Join(root, "storage")}, loads: map[string]int{}}
	f.https = &types.HttpsConfig{CertLocation: filepath.Join(root, "certificates"), NoSNIDefaultCert: true}
	if err := os.MkdirAll(f.https.CertLocation, 0700); err != nil {
		t.Fatal(err)
	}

	var magic *certmagic.Config
	f.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil },
	})
	t.Cleanup(f.cache.Stop)
	magic = certmagic.New(f.cache, certmagic.Config{
		Storage: f.storage,
		Issuers: []certmagic.Issuer{f.issuer},
	})

	servedSet := map[string]bool{}
	for _, name := range served {
		servedSet[name] = true
	}
	var logger *types.Logger
	logger, f.logs = newDNSTestLogger()
	f.certs = &dnsModeCerts{
		Logger:        logger,
		config:        func() *types.HttpsConfig { return f.https },
		magic:         magic,
		issuerKey:     f.issuer.IssuerKey(),
		onDemand:      onDemand,
		domainAllowed: func(domain string) (bool, error) { return servedSet[domain], nil },
		manageCtx:     context.Background(),
		names:         map[string]*dnsNameState{},
	}
	return f
}

// storeCert puts a cert for the subject in the cert storage, as a server
// which used another challenge earlier would have
func (f *dnsModeFixture) storeCert(subject string, notAfter time.Time) []byte {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	certPEM, err := f.ca.sign([]string{subject}, &key.PublicKey, notAfter)
	if err != nil {
		f.t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		f.t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	ctx := context.Background()
	if err := f.storage.Store(ctx, certmagic.StorageKeys.SiteCert(f.issuer.IssuerKey(), subject), certPEM); err != nil {
		f.t.Fatal(err)
	}
	if err := f.storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(f.issuer.IssuerKey(), subject), keyPEM); err != nil {
		f.t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	return block.Bytes
}

func (f *dnsModeFixture) get(serverName string) *x509.Certificate {
	f.t.Helper()
	cert, err := f.certs.GetCertificate(&tls.ClientHelloInfo{
		ServerName:        serverName,
		Conn:              fakeConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}},
		SupportedVersions: []uint16{tls.VersionTLS13},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384},
		SupportedCurves:   []tls.CurveID{tls.CurveP256, tls.CurveP384},
	})
	if err != nil {
		f.t.Fatalf("GetCertificate(%q) failed: %v", serverName, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		f.t.Fatal(err)
	}
	return leaf
}

func (f *dnsModeFixture) isDefault(leaf *x509.Certificate) bool {
	return isServerSelfSigned(leaf)
}

// The listed names are obtained with no handshake, and a subdomain is served
// from the wildcard cert
func TestDNSModeManagedCerts(t *testing.T) {
	f := newDNSModeFixture(t, []string{"example.com", "app.example.com", "other.example.org"}, false)
	if err := f.certs.magic.ManageSync(context.Background(), []string{"example.com", "*.example.com"}); err != nil {
		t.Fatal(err)
	}
	if issued := strings.Join(f.issuer.issuedNames(), ","); issued != "example.com,*.example.com" {
		t.Fatalf("issued = %s, want the listed names with no handshake", issued)
	}

	if leaf := f.get("example.com"); leaf.Subject.CommonName != "example.com" {
		t.Errorf("unexpected cert for example.com: %v", leaf.Subject)
	}
	for _, name := range []string{"app.example.com", "APP.example.com", "notserved.example.com"} {
		if leaf := f.get(name); leaf.Subject.CommonName != "*.example.com" {
			t.Errorf("%s was not served from the wildcard cert: %v", name, leaf.Subject)
		}
	}
	if issued := f.issuer.issuedNames(); len(issued) != 2 {
		t.Errorf("a cert was issued for a name covered by the wildcard: %v", issued)
	}

	// A served name which is not covered, and a handshake without SNI: default cert
	if leaf := f.get("other.example.org"); !f.isDefault(leaf) {
		t.Errorf("expected the default cert for a name which is not covered")
	}
	if leaf := f.get(""); !f.isDefault(leaf) {
		t.Errorf("expected the default cert without SNI")
	}
	f.https.NoSNIDefaultCert = false
	if _, err := f.certs.GetCertificate(&tls.ClientHelloInfo{}); err != errNoSNI {
		t.Errorf("handshake without SNI error = %v, want errNoSNI", err)
	}
}

// Names which are not served get the default cert and leave no state or
// warning behind, they are client controlled
func TestDNSModeUnservedNames(t *testing.T) {
	f := newDNSModeFixture(t, []string{"app.example.com"}, true)
	for i := range 50 {
		for _, name := range []string{fmt.Sprintf("x%d.attacker.example", i), "https://x/../../evil", "-flag", "10.0.0.1"} {
			if leaf := f.get(name); !f.isDefault(leaf) {
				t.Fatalf("expected the default cert for %s", name)
			}
		}
	}
	if len(f.certs.names) != 0 {
		t.Errorf("state kept for names which are not served: %d entries", len(f.certs.names))
	}
	if issued := f.issuer.issuedNames(); len(issued) != 0 {
		t.Errorf("certs issued for names which are not served: %v", issued)
	}
	if strings.Contains(f.logs.String(), `"level":"warn"`) {
		t.Errorf("warning logged for names which are not served: %s", f.logs.String())
	}
}

// On demand off: a cert in the storage from before is served until it
// expires and is not renewed, then the default cert is used
func TestDNSModeEarlierCerts(t *testing.T) {
	f := newDNSModeFixture(t, []string{"old.example.com", "expired.example.com", "none.example.com", "sub.wild.example.com"}, false)
	oldLeaf := f.storeCert("old.example.com", time.Now().Add(6*time.Hour))
	f.storeCert("expired.example.com", time.Now().Add(-time.Hour))
	wildLeaf := f.storeCert("*.wild.example.com", time.Now().Add(6*time.Hour))

	for range 5 {
		if leaf := f.get("old.example.com"); !bytes.Equal(leaf.Raw, oldLeaf) {
			t.Fatalf("the earlier cert from the storage was not served")
		}
	}
	if leaf := f.get("sub.wild.example.com"); !bytes.Equal(leaf.Raw, wildLeaf) {
		t.Errorf("the earlier wildcard cert from the storage was not served")
	}
	for _, name := range []string{"expired.example.com", "none.example.com"} {
		for range 3 {
			if leaf := f.get(name); !f.isDefault(leaf) {
				t.Errorf("expected the default cert for %s", name)
			}
		}
	}

	// One storage read for a name, not one for each handshake
	for _, name := range []string{"old.example.com", "none.example.com"} {
		if count := f.storage.loadCount(certmagic.StorageKeys.SiteCert(f.issuer.IssuerKey(), name)); count != 1 {
			t.Errorf("storage was read %d times for %s, want 1", count, name)
		}
	}
	if issued := f.issuer.issuedNames(); len(issued) != 0 {
		t.Errorf("certs issued with on demand off: %v", issued)
	}

	// One warning for a name, with the expiry date and what to do
	logs := f.logs.String()
	if count := strings.Count(logs, "Domain old.example.com is not covered"); count != 1 {
		t.Errorf("%d warnings for old.example.com, want 1", count)
	}
	if !strings.Contains(logs, "expires on "+time.Now().Add(6*time.Hour).UTC().Format(time.DateOnly)) ||
		!strings.Contains(logs, "Domain none.example.com is not covered by https dns_challenge_domains, using the default certificate") {
		t.Errorf("unexpected warnings: %s", logs)
	}

	// The earlier cert expires: default cert from then on
	f.certs.mu.Lock()
	f.certs.names["old.example.com"].expires = time.Now().Add(-time.Minute)
	f.certs.mu.Unlock()
	if leaf := f.get("old.example.com"); !f.isDefault(leaf) {
		t.Errorf("expected the default cert after the earlier cert expired")
	}
}

// On demand on: the cert is obtained in the background, once, and the
// handshake which started it does not wait for it
func TestDNSModeOnDemand(t *testing.T) {
	f := newDNSModeFixture(t, []string{"new.example.com"}, true)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			leaf := f.get("new.example.com")
			if !f.isDefault(leaf) && leaf.Subject.CommonName != "new.example.com" {
				t.Errorf("unexpected cert %v", leaf.Subject)
			}
		})
	}
	wg.Wait()

	deadline := time.Now().Add(10 * time.Second)
	for f.get("new.example.com").Subject.CommonName != "new.example.com" {
		if time.Now().After(deadline) {
			t.Fatal("the cert was not obtained in the background")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if issued := strings.Join(f.issuer.issuedNames(), ","); issued != "new.example.com" {
		t.Errorf("issued = %s, want one issuance", issued)
	}
	if strings.Contains(f.logs.String(), "is not covered by https dns_challenge_domains") {
		t.Errorf("unexpected warning with on demand on: %s", f.logs.String())
	}
}

// A name covered by dns_challenge_domains whose cert is not in the cache yet
// (certmagic is still obtaining or loading it after a server start) does not
// get its own cert and is not reported
func TestDNSModeListedNameNotInCache(t *testing.T) {
	for _, onDemand := range []bool{true, false} {
		f := newDNSModeFixture(t, []string{"example.com", "app.example.com", "a.b.example.com"}, onDemand)
		f.certs.domains = []string{"example.com", "*.example.com"}

		for _, name := range []string{"example.com", "app.example.com"} {
			if leaf := f.get(name); !f.isDefault(leaf) {
				t.Errorf("on demand %t: expected the default cert for %s while its cert is not ready", onDemand, name)
			}
		}
		// A wildcard covers one label
		f.get("a.b.example.com")
		time.Sleep(200 * time.Millisecond)

		wantIssued := ""
		if onDemand {
			wantIssued = "a.b.example.com"
		}
		if issued := strings.Join(f.issuer.issuedNames(), ","); issued != wantIssued {
			t.Errorf("on demand %t: issued = %q, want %q", onDemand, issued, wantIssued)
		}
		logs := f.logs.String()
		if strings.Contains(logs, "Domain app.example.com is not covered") || strings.Contains(logs, "Domain example.com is not covered") {
			t.Errorf("on demand %t: warning for a listed name: %s", onDemand, logs)
		}
		if !onDemand && !strings.Contains(logs, "Domain a.b.example.com is not covered") {
			t.Errorf("expected a warning for the name which is not covered: %s", logs)
		}
	}
}

// A failed read of the cert storage is not taken as "no earlier cert": the
// read is done again after a wait
func TestDNSModeStorageLookupRetry(t *testing.T) {
	f := newDNSModeFixture(t, []string{"old.example.com"}, false)
	oldLeaf := f.storeCert("old.example.com", time.Now().Add(6*time.Hour))
	key := certmagic.StorageKeys.SiteCert(f.issuer.IssuerKey(), "old.example.com")

	f.storage.setFail(true)
	for range 3 {
		if leaf := f.get("old.example.com"); !f.isDefault(leaf) {
			t.Fatal("expected the default cert while the storage is down")
		}
	}
	if count := f.storage.loadCount(key); count != 1 {
		t.Errorf("storage was read %d times while down, want 1 until the retry wait has passed", count)
	}

	f.storage.setFail(false)
	if leaf := f.get("old.example.com"); !f.isDefault(leaf) {
		t.Fatal("the storage was read again before the retry wait")
	}
	f.certs.mu.Lock()
	f.certs.names["old.example.com"].retryAt = time.Now().Add(-time.Second)
	f.certs.mu.Unlock()
	for range 3 {
		if leaf := f.get("old.example.com"); !bytes.Equal(leaf.Raw, oldLeaf) {
			t.Fatal("the earlier cert was not served after the storage came back")
		}
	}
	if count := f.storage.loadCount(key); count != 2 {
		t.Errorf("storage was read %d times, want 2", count)
	}
}
