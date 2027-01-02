// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"golang.org/x/sync/singleflight"
)

// ACME DNS-01 challenge through an external script. OpenRun does the ACME
// flow (certmagic), the script only creates and deletes the TXT record:
//
//	<script> present <fqdn> <value>
//	<script> cleanup <fqdn> <value>
//
// This is the contract of the lego "exec" DNS provider. The script path is
// static config only, it is an exec path for the server process

const (
	dnsChallengePrefix       = "_acme-challenge."
	dnsChallengeLockPrefix   = "dns_challenge_"
	dnsChallengeUnlockWait   = 30 * time.Second
	dnsScriptOutputLimit     = 16 * 1024
	dnsScriptWaitDelay       = 5 * time.Second
	dnsDefaultScriptTimeout  = 60 * time.Second
	dnsDefaultPropagation    = 2 * time.Minute
	dnsLegacyCertWarnEvery   = time.Hour
	dnsStorageLookupTimeout  = 10 * time.Second
	dnsStorageLookupRetry    = time.Minute // wait before the cert storage is read again for a name after an error
	dnsReservedEnvNamePrefix = "OPENRUN_DNS_"
)

var (
	dnsChallengeValueRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
	dnsEnvNameRegex        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// dnsChallengeEnabled reports whether the DNS-01 challenge script is configured
func dnsChallengeEnabled(cfg *types.HttpsConfig) bool {
	return strings.TrimSpace(cfg.DNSChallengeScript) != ""
}

// dnsChallengeSettings is the validated DNS challenge config
type dnsChallengeSettings struct {
	scriptPath         string   // resolved (symlinks followed) at server start
	scriptHash         [32]byte // SHA-256 of the script at server start
	domains            []string // names managed from server start
	env                []string // env for the script, the server env is not passed
	onDemand           bool
	logOutput          bool
	overrideDomain     string // without the trailing dot, lowercased
	scriptTimeout      time.Duration
	propagationTimeout time.Duration // -1 skips the propagation check
	propagationDelay   time.Duration
	resolvers          []string
}

// loadDNSChallengeSettings validates the DNS challenge config. The script is
// pinned here: its resolved path and hash are recorded, and a script which
// changes later is not run until the server is restarted
func loadDNSChallengeSettings(cfg *types.HttpsConfig) (*dnsChallengeSettings, error) {
	if !acmeEnabled(cfg) {
		return nil, fmt.Errorf("https dns_challenge_script requires ACME to be enabled, set service_email or acme_ca_url")
	}
	if cfg.EnableHTTPChallenge {
		return nil, fmt.Errorf("https enable_http_challenge cannot be used with dns_challenge_script, " +
			"DNS-01 is the only challenge used when the script is set")
	}

	settings := &dnsChallengeSettings{
		onDemand:  cfg.DNSChallengeOnDemand,
		logOutput: cfg.DNSChallengeLogOutput,
		resolvers: cfg.DNSResolvers,
	}

	scriptPath := strings.TrimSpace(cfg.DNSChallengeScript)
	if !filepath.IsAbs(scriptPath) {
		return nil, fmt.Errorf("https dns_challenge_script %q has to be an absolute path", scriptPath)
	}
	resolved, err := checkDNSScriptPath(scriptPath)
	if err != nil {
		return nil, fmt.Errorf("https dns_challenge_script %s: %w", scriptPath, err)
	}
	settings.scriptPath = resolved
	scriptFile, err := os.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("https dns_challenge_script %s: %w", scriptPath, err)
	}
	settings.scriptHash, err = hashFile(scriptFile)
	scriptFile.Close() //nolint:errcheck
	if err != nil {
		return nil, fmt.Errorf("https dns_challenge_script %s: %w", scriptPath, err)
	}

	for _, entry := range cfg.DNSChallengeDomains {
		domain := strings.ToLower(strings.TrimSpace(entry))
		base := strings.TrimPrefix(domain, "*.")
		if !isValidCertHostname(base) || net.ParseIP(base) != nil || strings.HasPrefix(base, "_") {
			return nil, fmt.Errorf("invalid https dns_challenge_domains entry %q, expected a domain or *.<domain>", entry)
		}
		if !slices.Contains(settings.domains, domain) {
			settings.domains = append(settings.domains, domain)
		}
	}
	if len(settings.domains) == 0 && !settings.onDemand {
		return nil, fmt.Errorf("https dns_challenge_script is set with no dns_challenge_domains and " +
			"dns_challenge_on_demand off: no certificate would be obtained")
	}

	if settings.overrideDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.DNSChallengeOverrideDomain), ".")); settings.overrideDomain != "" &&
		!isValidCertHostname(settings.overrideDomain) {
		return nil, fmt.Errorf("invalid https dns_challenge_override_domain %q", cfg.DNSChallengeOverrideDomain)
	}

	if settings.scriptTimeout, err = parseDNSDuration("dns_challenge_script_timeout", cfg.DNSChallengeScriptTimeout, dnsDefaultScriptTimeout, false); err != nil {
		return nil, err
	}
	if settings.scriptTimeout <= 0 {
		return nil, fmt.Errorf("https dns_challenge_script_timeout has to be more than zero")
	}
	if settings.propagationTimeout, err = parseDNSDuration("dns_propagation_timeout", cfg.DNSPropagationTimeout, dnsDefaultPropagation, true); err != nil {
		return nil, err
	}
	if settings.propagationDelay, err = parseDNSDuration("dns_propagation_delay", cfg.DNSPropagationDelay, 0, false); err != nil {
		return nil, err
	}

	settings.env = dnsScriptBaseEnv()
	names := make([]string, 0, len(cfg.DNSChallengeEnv))
	for name := range cfg.DNSChallengeEnv {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !dnsEnvNameRegex.MatchString(name) || strings.HasPrefix(name, dnsReservedEnvNamePrefix) {
			return nil, fmt.Errorf("invalid https dns_challenge_env name %q", name)
		}
		settings.env = append(settings.env, name+"="+cfg.DNSChallengeEnv[name])
	}
	return settings, nil
}

// parseDNSDuration parses a duration setting. With allowSkip, "-1" is
// returned as -1 (certmagic's value for no propagation check)
func parseDNSDuration(name, value string, defaultValue time.Duration, allowSkip bool) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return defaultValue, nil
	}
	if allowSkip && value == "-1" {
		return -1, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 0 {
		return 0, fmt.Errorf("invalid https %s %q, expected a duration like 90s or 2m", name, value)
	}
	return duration, nil
}

func hashFile(file *os.File) ([32]byte, error) {
	var sum [32]byte
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return sum, err
	}
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}

// cappedBuffer keeps the first limit bytes written to it
type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if remaining := c.limit - c.buf.Len(); remaining > 0 {
		c.buf.Write(p[:min(len(p), remaining)])
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// execDNSProvider is the certmagic DNS provider which runs the script
type execDNSProvider struct {
	*types.Logger
	settings *dnsChallengeSettings
	// locker is the cert storage. A lock on the record name is held from
	// present to cleanup: certmagic locks by cert name, so example.com and
	// *.example.com (same record name) can be issued at the same time, also
	// by two servers. The ACME client runs the cleanup for every challenge
	// it presented, and the lock lease ends if the server dies in between
	locker certmagic.Locker
}

var _ certmagic.DNSProvider = (*execDNSProvider)(nil)

func newExecDNSProvider(logger *types.Logger, settings *dnsChallengeSettings, locker certmagic.Locker) *execDNSProvider {
	return &execDNSProvider{Logger: logger, settings: settings, locker: locker}
}

// challengeRecord validates a record passed by certmagic and returns the
// absolute record name (with the trailing dot) and the TXT value
func (p *execDNSProvider) challengeRecord(zone string, rec libdns.Record) (fqdn, value string, err error) {
	rr := rec.RR()
	if rr.Type != "TXT" {
		return "", "", fmt.Errorf("unexpected DNS record type %q for the DNS challenge", rr.Type)
	}
	name := strings.ToLower(strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), "."))
	// The name is validated without the trailing dot, which the hostname
	// check reads as an empty label
	if !isValidCertHostname(name) || (!strings.HasPrefix(name, dnsChallengePrefix) && name != p.settings.overrideDomain) {
		return "", "", fmt.Errorf("unexpected DNS challenge record name %q", name)
	}
	if !dnsChallengeValueRegex.MatchString(rr.Data) {
		return "", "", fmt.Errorf("unexpected DNS challenge value for %s", name)
	}
	return name + ".", rr.Data, nil
}

// AppendRecords runs "present" for the challenge record. certmagic passes
// the one TXT record of a challenge in a call
func (p *execDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if len(recs) != 1 {
		return nil, fmt.Errorf("expected one DNS challenge record, got %d", len(recs))
	}
	fqdn, value, err := p.challengeRecord(zone, recs[0])
	if err != nil {
		return nil, err
	}
	if err := p.lockRecord(ctx, fqdn); err != nil {
		return nil, err
	}
	if err := p.run(ctx, "present", fqdn, value, zone); err != nil {
		p.unlockRecord(fqdn)
		return nil, err
	}
	return recs, nil
}

// DeleteRecords runs "cleanup" for the challenge record
func (p *execDNSProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if len(recs) != 1 {
		return nil, fmt.Errorf("expected one DNS challenge record, got %d", len(recs))
	}
	fqdn, value, err := p.challengeRecord(zone, recs[0])
	if err != nil {
		return nil, err
	}
	defer p.unlockRecord(fqdn)
	// The cleanup is run even if the challenge context is done, the script
	// has its own timeout
	if err := p.run(context.WithoutCancel(ctx), "cleanup", fqdn, value, zone); err != nil {
		return nil, err
	}
	return recs, nil
}

func dnsRecordLockName(fqdn string) string {
	return dnsChallengeLockPrefix + strings.TrimSuffix(fqdn, ".")
}

func (p *execDNSProvider) lockRecord(ctx context.Context, fqdn string) error {
	if err := p.locker.Lock(ctx, dnsRecordLockName(fqdn)); err != nil {
		return fmt.Errorf("error locking DNS challenge record %s: %w", fqdn, err)
	}
	return nil
}

func (p *execDNSProvider) unlockRecord(fqdn string) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsChallengeUnlockWait)
	defer cancel()
	if err := p.locker.Unlock(ctx, dnsRecordLockName(fqdn)); err != nil {
		p.Warn().Err(err).Msgf("error releasing DNS challenge record %s lock", fqdn)
	}
}

// run runs the pinned script. The output of the script is not logged unless
// dns_challenge_log_output is set: a failing script can print its credentials
func (p *execDNSProvider) run(ctx context.Context, action, fqdn, value, zone string) error {
	start := time.Now()
	scriptFile, err := os.Open(p.settings.scriptPath)
	if err != nil {
		// A script which was replaced (a Kubernetes ConfigMap update removes
		// the old file) is picked up at the next server start
		return fmt.Errorf("error opening dns challenge script: %w. If the script was changed or moved, restart the server", err)
	}
	defer scriptFile.Close() //nolint:errcheck
	hash, err := hashFile(scriptFile)
	if err != nil {
		return fmt.Errorf("error reading dns challenge script: %w", err)
	}
	if hash != p.settings.scriptHash {
		return fmt.Errorf("dns challenge script %s has changed since the server was started, not running it. "+
			"Restart the server to use the changed script", p.settings.scriptPath)
	}

	runCtx, cancel := context.WithTimeout(ctx, p.settings.scriptTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, p.settings.scriptPath, action, fqdn, value)
	cmd.Dir = filepath.Dir(p.settings.scriptPath)
	cmd.Env = append(slices.Clone(p.settings.env),
		"OPENRUN_DNS_ACTION="+action,
		"OPENRUN_DNS_FQDN="+fqdn,
		"OPENRUN_DNS_VALUE="+value,
		"OPENRUN_DNS_ZONE="+zone,
	)
	system.SetProcessGroup(cmd)
	cmd.Cancel = func() error { return system.KillGroup(cmd.Process) }
	cmd.WaitDelay = dnsScriptWaitDelay
	// On Linux the file which was hashed is the one which is executed
	useDNSScriptFile(cmd, scriptFile)

	var output *cappedBuffer
	if p.settings.logOutput {
		output = &cappedBuffer{limit: dnsScriptOutputLimit}
		cmd.Stdout, cmd.Stderr = output, output
	}

	err = cmd.Run()
	duration := time.Since(start).Round(time.Millisecond)
	if err != nil && runCtx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("timed out after %s", p.settings.scriptTimeout)
	}
	event := p.Info()
	if err != nil {
		event = p.Warn().Err(err)
	}
	event = event.Str("action", action).Str("record", fqdn).Dur("duration", duration)
	if output != nil {
		event = event.Str("output", output.String())
	}
	event.Msg("DNS challenge script run")
	if err != nil {
		return fmt.Errorf("dns challenge script %s failed for %s: %w", action, fqdn, err)
	}
	return nil
}

// dnsNameState is what is known about a served name which has no managed cert
type dnsNameState struct {
	checked   bool             // the cert storage was looked up for an earlier cert
	retryAt   time.Time        // when to read the storage again, after a failed lookup
	earlier   *tls.Certificate // cert found in storage, served until it expires
	expires   time.Time
	submitted bool      // passed to certmagic for background issuance (on demand)
	warnedAt  time.Time // last "not in dns_challenge_domains" warning
}

// dnsModeCerts is the TLS GetCertificate implementation when the DNS challenge
// script is set. The certmagic config has no OnDemand in this mode: with
// OnDemand set certmagic does not obtain the listed names at startup, and it
// fails the handshake for a name it does not issue for. certmagic serves the
// managed certs (exact and wildcard) from its cache. For any other name:
//
//   - a name which is not served by this server gets the default cert
//   - a served name with an unexpired cert in the cert storage, from a server
//     which used another challenge earlier, is served that cert
//   - with dns_challenge_on_demand, a cert is obtained in the background
//   - otherwise the default cert is served
//
// No handshake waits for an issuance. State is kept only for served names,
// which clients cannot add to
type dnsModeCerts struct {
	*types.Logger
	config        func() *types.HttpsConfig
	magic         *certmagic.Config
	issuerKey     string
	domains       []string // dns_challenge_domains, managed by certmagic from server start
	onDemand      bool
	domainAllowed func(domain string) (bool, error)
	manageCtx     context.Context

	mu      sync.Mutex // for names and the states in it, not held during a storage read
	names   map[string]*dnsNameState
	lookups singleflight.Group // one storage read at a time for a name
}

func (d *dnsModeCerts) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	certDir := os.ExpandEnv(d.config().CertLocation)
	if hello.ServerName == "" {
		if !d.config().NoSNIDefaultCert {
			return nil, errNoSNI
		}
		return loadDefaultCertificate(d.Logger, certDir)
	}

	if cert, err := d.magic.GetCertificate(hello); err == nil && cert != nil {
		return cert, nil
	}

	name := strings.ToLower(hello.ServerName)
	if !isValidCertHostname(name) || net.ParseIP(name) != nil {
		return loadDefaultCertificate(d.Logger, certDir)
	}
	allowed, err := d.domainAllowed(name)
	if err != nil {
		d.Warn().Err(err).Msgf("error checking domain %s for certificate lookup", name)
	}
	if err != nil || !allowed {
		d.Debug().Msgf("No certificate for TLS server name %s, not a configured domain", name)
		return loadDefaultCertificate(d.Logger, certDir)
	}

	if cert := d.servedNameCertificate(name); cert != nil {
		return cert, nil
	}
	return loadDefaultCertificate(d.Logger, certDir)
}

// servedNameCertificate handles a served name which has no managed cert in
// the cache. It returns the earlier cert from the storage if there is one
// which has not expired, nil for the default cert
func (d *dnsModeCerts) servedNameCertificate(name string) *tls.Certificate {
	d.mu.Lock()
	state := d.names[name]
	if state == nil {
		state = &dnsNameState{}
		d.names[name] = state
	}
	lookup := !state.checked && !time.Now().Before(state.retryAt)
	d.mu.Unlock()

	if lookup {
		// The storage is read once for a name. A failed read is tried again later
		d.lookups.Do(name, func() (any, error) { //nolint:errcheck
			cert, expires, err := d.loadStoredCertificate(name)
			d.mu.Lock()
			defer d.mu.Unlock()
			if err != nil {
				d.Warn().Err(err).Msgf("error reading stored certificate for %s", name)
				state.retryAt = time.Now().Add(dnsStorageLookupRetry)
				return nil, nil
			}
			state.checked, state.earlier, state.expires = true, cert, expires
			return nil, nil
		})
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if state.earlier != nil && !time.Now().Before(state.expires) {
		state.earlier = nil
	}
	if d.listed(name) {
		// certmagic is obtaining or loading the cert for a listed name (this
		// happens after each server start) or has failed to and is retrying.
		// No cert is requested for the name itself and no warning is due
		return state.earlier
	}

	if d.onDemand {
		if !state.submitted {
			state.submitted = true
			d.Info().Msgf("Obtaining certificate for %s in the background using the DNS challenge", name)
			// certmagic loads the cert from the storage if it is there, else
			// obtains it, and retries a failed issuance on its own
			if err := d.magic.ManageAsync(d.manageCtx, []string{name}); err != nil {
				d.Warn().Err(err).Msgf("error starting certificate management for %s", name)
				state.submitted = false
			}
		}
	} else if time.Since(state.warnedAt) >= dnsLegacyCertWarnEvery {
		state.warnedAt = time.Now()
		if state.earlier != nil {
			d.Warn().Msgf("Domain %s is not covered by https dns_challenge_domains: its certificate expires on %s and "+
				"will not be renewed, the default certificate is used after that. Add the domain or a wildcard for it "+
				"to dns_challenge_domains", name, state.expires.Format(time.DateOnly))
		} else {
			d.Warn().Msgf("Domain %s is not covered by https dns_challenge_domains, using the default certificate. "+
				"Add the domain or a wildcard for it to dns_challenge_domains", name)
		}
	}
	return state.earlier
}

// listed reports whether the name is covered by dns_challenge_domains, as
// an entry or through a wildcard entry for its parent
func (d *dnsModeCerts) listed(name string) bool {
	if slices.Contains(d.domains, name) {
		return true
	}
	_, parent, ok := strings.Cut(name, ".")
	return ok && slices.Contains(d.domains, "*."+parent)
}

// loadStoredCertificate reads the cert for the name (exact, then the
// wildcard for its parent) from the cert storage. The cert is nil if there is
// none which is valid for the name. An error is a failed storage read
func (d *dnsModeCerts) loadStoredCertificate(name string) (*tls.Certificate, time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsStorageLookupTimeout)
	defer cancel()
	candidates := []string{name}
	if _, parent, ok := strings.Cut(name, "."); ok && strings.Contains(parent, ".") {
		candidates = append(candidates, "*."+parent)
	}
	for _, subject := range candidates {
		certPEM, err := d.magic.Storage.Load(ctx, certmagic.StorageKeys.SiteCert(d.issuerKey, subject))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, time.Time{}, err
		}
		keyPEM, err := d.magic.Storage.Load(ctx, certmagic.StorageKeys.SitePrivateKey(d.issuerKey, subject))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, time.Time{}, err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			d.Warn().Err(err).Msgf("error loading stored certificate for %s", subject)
			continue
		}
		leaf := certLeaf(&cert)
		if leaf == nil || !time.Now().Before(leaf.NotAfter) || leaf.VerifyHostname(name) != nil {
			continue
		}
		return &cert, leaf.NotAfter, nil
	}
	return nil, time.Time{}, nil
}
