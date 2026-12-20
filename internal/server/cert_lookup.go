// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/openrundev/openrun/internal/types"
	"golang.org/x/sync/singleflight"
)

const (
	mkcertTimeout     = 30 * time.Second
	mkcertFailureWait = time.Minute // a failed mkcert run is not retried for the domain within this window
)

// diskCertProvider is the TLS GetCertificate implementation used when ACME is
// disabled. It serves <domain>.crt/<domain>.key from the cert location, creating
// them using mkcert for local dev domains, and falls back to a default self signed
// cert. The SNI is client controlled and is read before any HTTP level checks, so
// it is used for file lookups only after it passes hostname validation and the
// allowed domain check
type diskCertProvider struct {
	*types.Logger
	config        func() *types.HttpsConfig
	mkcertPath    string
	mkcertDomains []string // https.mkcert_domains patterns, see parseMkcertDomains
	domainAllowed func(domain string) (bool, error)

	mkcertGroup    singleflight.Group
	failureMu      sync.Mutex
	mkcertFailures map[string]time.Time // domain -> time of the last failed mkcert run
}

func newDiskCertProvider(logger *types.Logger, config func() *types.HttpsConfig, mkcertPath string,
	domainAllowed func(domain string) (bool, error)) (*diskCertProvider, error) {
	mkcertDomains, err := parseMkcertDomains(config().MkcertDomains)
	if err != nil {
		return nil, err
	}
	return &diskCertProvider{
		Logger:         logger,
		config:         config,
		mkcertPath:     mkcertPath,
		mkcertDomains:  mkcertDomains,
		domainAllowed:  domainAllowed,
		mkcertFailures: map[string]time.Time{},
	}, nil
}

func (d *diskCertProvider) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	certDir := os.ExpandEnv(d.config().CertLocation)
	if hello.ServerName != "" && d.config().EnableCertLookup {
		if cert, ok := d.domainCertificate(certDir, hello.ServerName); ok {
			return cert, nil
		}
	}

	return loadDefaultCertificate(d.Logger, certDir)
}

// defaultCertCache holds the parsed default cert, so that handshakes which
// get the default cert (all the handshakes from a load balancer which sends no
// SNI) do not read and parse the cert files each time. The entry is keyed by
// the size and modification time of the files: a cert replaced on disk is
// picked up without a restart. The mutex also serializes the creation of the
// self signed cert, so that concurrent handshakes do not write the cert files
// at the same time
var defaultCertCache struct {
	sync.RWMutex
	key  defaultCertKey
	cert *tls.Certificate
}

// defaultCertKey identifies a version of the default cert files
type defaultCertKey struct {
	certPath, keyPath string
	certSize, keySize int64
	certTime, keyTime time.Time
}

// statDefaultCert returns the cache key for the cert files. exists is false
// with no error only if both the files are confirmed to be absent. A pair with
// one file missing (for example during a cert rotation) or a file which
// cannot be checked is an error: generating a cert then would overwrite the
// existing cert or key
func statDefaultCert(certFilePath, certKeyPath string) (key defaultCertKey, exists bool, err error) {
	certInfo, certErr := os.Stat(certFilePath)
	keyInfo, keyErr := os.Stat(certKeyPath)
	switch {
	case certErr == nil && keyErr == nil:
		return defaultCertKey{
			certPath: certFilePath, keyPath: certKeyPath,
			certSize: certInfo.Size(), keySize: keyInfo.Size(),
			certTime: certInfo.ModTime(), keyTime: keyInfo.ModTime(),
		}, true, nil
	case errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist):
		return defaultCertKey{}, false, nil
	case certErr != nil && !errors.Is(certErr, fs.ErrNotExist):
		return defaultCertKey{}, false, fmt.Errorf("error checking default certificate: %w", certErr)
	case keyErr != nil && !errors.Is(keyErr, fs.ErrNotExist):
		return defaultCertKey{}, false, fmt.Errorf("error checking default certificate key: %w", keyErr)
	case certErr != nil:
		return defaultCertKey{}, false, fmt.Errorf("default certificate %s is missing while the key %s exists, not generating a new one",
			certFilePath, certKeyPath)
	default:
		return defaultCertKey{}, false, fmt.Errorf("default certificate key %s is missing while the certificate %s exists, not generating a new one",
			certKeyPath, certFilePath)
	}
}

// loadDefaultCertificate returns the default cert (default.crt/default.key)
// from the cert location, creating a self signed one if the files are missing
func loadDefaultCertificate(logger *types.Logger, certDir string) (*tls.Certificate, error) {
	certFilePath := filepath.Join(certDir, DEFAULT_CERT_FILE)
	certKeyPath := filepath.Join(certDir, DEFAULT_KEY_FILE)

	key, exists, err := statDefaultCert(certFilePath, certKeyPath)
	if err != nil {
		return nil, err
	}
	if exists {
		defaultCertCache.RLock()
		cert, cachedKey := defaultCertCache.cert, defaultCertCache.key
		defaultCertCache.RUnlock()
		if cert != nil && cachedKey == key {
			return cert, nil
		}
	}

	defaultCertCache.Lock()
	defer defaultCertCache.Unlock()
	// Checked again with the lock held: another handshake could have created
	// or loaded the cert in the meantime
	key, exists, err = statDefaultCert(certFilePath, certKeyPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		logger.Info().Msgf("Generating default self signed certificate")
		err := GenerateSelfSignedCertificate(certFilePath, certKeyPath, 365*24*time.Hour)
		if err != nil {
			return nil, fmt.Errorf("error generating self signed certificate: %w", err)
		}
		key, exists, err = statDefaultCert(certFilePath, certKeyPath)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("default certificate files missing after generation in %s", certDir)
		}
	} else if defaultCertCache.cert != nil && defaultCertCache.key == key {
		return defaultCertCache.cert, nil
	}

	cert, err := tls.LoadX509KeyPair(certFilePath, certKeyPath)
	if err != nil {
		return nil, err
	}
	defaultCertCache.key, defaultCertCache.cert = key, &cert
	return &cert, nil
}

// errNoSNI is the handshake error for a client which sends no server name
// when https.no_sni_default_cert is false
var errNoSNI = errors.New("TLS handshake without a server name (SNI) refused, no_sni_default_cert is false")

// noSNIDefaultCert wraps the GetCertificate used when ACME is enabled. A TLS
// handshake without a server name (SNI) cannot be matched to a domain. Such
// handshakes come from clients which connect by IP address and from load
// balancers which do not send SNI to their targets (for example an AWS ALB
// HTTPS target group). Those get the default cert, or are refused if
// https.no_sni_default_cert is set to false. They are not passed to certmagic:
// it uses the local IP address of the connection as the name, which can serve
// a cert held for that IP or start an ACME order for it
func noSNIDefaultCert(logger *types.Logger, config func() *types.HttpsConfig,
	next func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != "" {
			return next(hello)
		}
		if !config().NoSNIDefaultCert {
			return nil, errNoSNI
		}
		return loadDefaultCertificate(logger, os.ExpandEnv(config().CertLocation))
	}
}

// domainCertificate returns the cert for the domain from the cert location,
// generating it using mkcert if required. ok is false if the default cert
// should be used instead
func (d *diskCertProvider) domainCertificate(certDir, serverName string) (*tls.Certificate, bool) {
	domain := strings.ToLower(serverName)
	if !isValidCertHostname(domain) {
		d.Debug().Msgf("Ignoring invalid TLS server name %q", serverName)
		return nil, false
	}
	allowed, err := d.domainAllowed(domain)
	if err != nil {
		d.Warn().Err(err).Msgf("error checking domain %s for certificate lookup", domain)
		return nil, false
	}
	if !allowed {
		d.Debug().Msgf("Ignoring TLS server name %s, not a configured domain", domain)
		return nil, false
	}

	certFilePath := filepath.Join(certDir, domain+".crt")
	certKeyPath := filepath.Join(certDir, domain+".key")
	if !pathWithin(certDir, certFilePath) || !pathWithin(certDir, certKeyPath) {
		// Not expected after hostname validation, checked as a safeguard
		d.Warn().Msgf("Ignoring TLS server name %q, cert path is outside cert location", serverName)
		return nil, false
	}

	if !certPairExists(certFilePath, certKeyPath) {
		if d.mkcertPath == "" || !d.isMkcertDomain(domain) || !d.generateMkcert(domain, certFilePath, certKeyPath) {
			return nil, false
		}
	}

	cert, err := tls.LoadX509KeyPair(certFilePath, certKeyPath)
	if err != nil {
		d.Warn().Err(err).Msgf("error loading certificate for domain %s", domain)
		return nil, false
	}
	return &cert, true
}

// generateMkcert creates the cert files for the domain using mkcert. Concurrent
// handshakes for a domain share one mkcert run, and a failed run is not retried
// until mkcertFailureWait has passed
func (d *diskCertProvider) generateMkcert(domain, certFilePath, certKeyPath string) bool {
	if d.recentMkcertFailure(domain) {
		return false
	}
	_, err, _ := d.mkcertGroup.Do(domain, func() (any, error) {
		if certPairExists(certFilePath, certKeyPath) {
			return nil, nil // created by a run which completed before this one started
		}
		d.Info().Msgf("Generating mkcert certificate for domain %s", domain)
		mkcertCtx, mkcertCancel := context.WithTimeout(context.Background(), mkcertTimeout)
		defer mkcertCancel()
		// "--" so that the domain is never parsed as a mkcert flag
		cmd := exec.CommandContext(mkcertCtx, d.mkcertPath, "-cert-file", certFilePath, "-key-file", certKeyPath, "--", domain)
		if output, err := cmd.CombinedOutput(); err != nil {
			d.recordMkcertFailure(domain)
			return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil, nil
	})
	if err != nil {
		d.Warn().Err(err).Msgf("error generating certificate using mkcert for domain %s, using default certificate", domain)
		return false
	}
	return certPairExists(certFilePath, certKeyPath)
}

func (d *diskCertProvider) recentMkcertFailure(domain string) bool {
	d.failureMu.Lock()
	defer d.failureMu.Unlock()
	failedAt, ok := d.mkcertFailures[domain]
	if ok && time.Since(failedAt) >= mkcertFailureWait {
		delete(d.mkcertFailures, domain)
		return false
	}
	return ok
}

func (d *diskCertProvider) recordMkcertFailure(domain string) {
	d.failureMu.Lock()
	defer d.failureMu.Unlock()
	d.mkcertFailures[domain] = time.Now()
}

func certPairExists(certFilePath, certKeyPath string) bool {
	_, certErr := os.Stat(certFilePath)
	_, keyErr := os.Stat(certKeyPath)
	return certErr == nil && keyErr == nil
}

// pathWithin returns true if target is a file under dir
func pathWithin(dir, target string) bool {
	rel, err := filepath.Rel(dir, target)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// isValidCertHostname checks that the lowercased name is a DNS hostname: dot
// separated labels of letters, digits, '-' and '_', no label starting or ending
// with '-'. This rules out path separators, "..", and mkcert flag or URL syntax
func isValidCertHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// parseMkcertDomains validates and lowercases the https.mkcert_domains patterns:
// a hostname matches exactly, "*.<hostname>" matches any subdomain of it and "*"
// matches all domains. mkcert certs are trusted only on machines with the mkcert
// CA installed, so the default is local dev domains only
func parseMkcertDomains(patterns []string) ([]string, error) {
	parsed := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern != "*" && !isValidCertHostname(strings.TrimPrefix(pattern, "*.")) {
			return nil, fmt.Errorf("invalid https.mkcert_domains entry %q, expected a domain, *.<domain> or *", pattern)
		}
		parsed = append(parsed, pattern)
	}
	return parsed, nil
}

func (d *diskCertProvider) isMkcertDomain(domain string) bool {
	for _, pattern := range d.mkcertDomains {
		if pattern == "*" || pattern == domain {
			return true
		}
		if suffix, ok := strings.CutPrefix(pattern, "*"); ok && strings.HasSuffix(domain, suffix) {
			return true
		}
	}
	return false
}
