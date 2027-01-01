// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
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
	mkcertCARootWait  = 5 * time.Second

	// certRenewBefore is how long before their expiry the certs created by the
	// server (the self signed default cert and the mkcert certs) are recreated.
	// Cert files from any other source are never modified
	certRenewBefore = 30 * 24 * time.Hour

	selfSignedCertOrg = "OpenRun Server"        // subject of the self signed default cert
	mkcertIssuerOrg   = "mkcert development CA" // issuer organization of the certs mkcert creates
	wildcardCertLabel = "_"                     // file name label for a wildcard cert: _.example.com.crt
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
	serverName := hello.ServerName
	if serverName == "" {
		// No SNI is sent when connecting by IP address. The IP address the
		// client connected to is used as the name, so that a server reached
		// by IP (default_domain set to an IP) can have a cert file or a
		// mkcert cert for it. It goes through the same allowed domain check
		serverName = localIPName(hello)
	}
	if serverName != "" && d.config().EnableCertLookup {
		if cert, ok := d.domainCertificate(certDir, serverName); ok {
			return cert, nil
		}
	}

	return loadDefaultCertificate(d.Logger, certDir)
}

// localIPName returns the local IPv4 address of the connection, empty if it is
// not available. IPv6 addresses are not used: they are not valid file names on
// all platforms
func localIPName(hello *tls.ClientHelloInfo) string {
	if hello.Conn == nil {
		return ""
	}
	tcpAddr, ok := hello.Conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return ""
	}
	ip4 := tcpAddr.IP.To4()
	if ip4 == nil || ip4.IsUnspecified() {
		return ""
	}
	return ip4.String()
}

// logSetup logs where the certs are loaded from and how mkcert is set up.
// The cert location can use env variables, and the mkcert CA is per user, so a
// server started as a different user (for example using sudo) can end up
// with a different cert folder and a CA which the browsers do not trust
func (d *diskCertProvider) logSetup() {
	certDir := os.ExpandEnv(d.config().CertLocation)
	d.Info().Msgf("TLS certificates are loaded from %s (cert lookup enabled: %t)", certDir, d.config().EnableCertLookup)
	if d.mkcertPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), mkcertCARootWait)
	defer cancel()
	output, err := exec.CommandContext(ctx, d.mkcertPath, "-CAROOT").Output()
	caRoot := strings.TrimSpace(string(output))
	if err != nil || caRoot == "" {
		d.Debug().Err(err).Msg("could not get the mkcert CA location")
		return
	}
	if _, err := os.Stat(filepath.Join(caRoot, "rootCA.pem")); err != nil {
		d.Warn().Msgf("mkcert CA not found in %s for the user running the server. Certificates created using mkcert "+
			"will not be trusted by browsers: run \"mkcert -install\" as the user which runs the server, "+
			"or set the CAROOT env variable to the folder of an installed mkcert CA", caRoot)
		return
	}
	d.Info().Msgf("mkcert CA location %s, mkcert domains %v", caRoot, d.mkcertDomains)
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
	// renewAt is when the cached cert has to be recreated, set only for the
	// self signed cert created by the server
	renewAt time.Time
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
		cert, cachedKey, renewAt := defaultCertCache.cert, defaultCertCache.key, defaultCertCache.renewAt
		defaultCertCache.RUnlock()
		if cert != nil && cachedKey == key && (renewAt.IsZero() || time.Now().Before(renewAt)) {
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
		logger.Info().Msgf("Generating default self signed certificate %s", certFilePath)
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
	} else if defaultCertCache.cert != nil && defaultCertCache.key == key &&
		(defaultCertCache.renewAt.IsZero() || time.Now().Before(defaultCertCache.renewAt)) {
		return defaultCertCache.cert, nil
	}

	cert, err := tls.LoadX509KeyPair(certFilePath, certKeyPath)
	if err != nil {
		return nil, fmt.Errorf("error loading default certificate %s: %w", certFilePath, err)
	}

	// The self signed cert created by the server is valid for a year, it is
	// recreated when it is close to its expiry. A default cert from any other
	// source is served as it is
	var renewAt time.Time
	if leaf := certLeaf(&cert); leaf != nil && isServerSelfSigned(leaf) {
		renewAt = leaf.NotAfter.Add(-certRenewBefore)
		if !time.Now().Before(renewAt) {
			logger.Info().Msgf("Default self signed certificate %s expires on %s, generating a new one",
				certFilePath, leaf.NotAfter.Format(time.DateOnly))
			renewed, renewedKey, renewedAt, renewErr := renewSelfSignedCertificate(certFilePath, certKeyPath)
			if renewErr != nil {
				// The existing cert is served, the renewal is tried again later
				logger.Warn().Err(renewErr).Msgf("error renewing default self signed certificate %s", certFilePath)
				renewAt = time.Now().Add(mkcertFailureWait)
				if newKey, newExists, statErr := statDefaultCert(certFilePath, certKeyPath); statErr == nil && newExists {
					key = newKey
				}
			} else {
				cert, key, renewAt = *renewed, renewedKey, renewedAt
			}
		}
	}
	defaultCertCache.key, defaultCertCache.cert, defaultCertCache.renewAt = key, &cert, renewAt
	return &cert, nil
}

// renewSelfSignedCertificate replaces the self signed default cert. The new
// pair is created next to the existing one and renamed into place, so that
// a failure leaves the existing cert usable
func renewSelfSignedCertificate(certFilePath, certKeyPath string) (*tls.Certificate, defaultCertKey, time.Time, error) {
	fail := func(err error) (*tls.Certificate, defaultCertKey, time.Time, error) {
		return nil, defaultCertKey{}, time.Time{}, err
	}
	tmpCert, tmpKey := certFilePath+".new", certKeyPath+".new"
	defer os.Remove(tmpCert) //nolint:errcheck
	defer os.Remove(tmpKey)  //nolint:errcheck
	if err := GenerateSelfSignedCertificate(tmpCert, tmpKey, 365*24*time.Hour); err != nil {
		return fail(err)
	}
	cert, err := tls.LoadX509KeyPair(tmpCert, tmpKey)
	if err != nil {
		return fail(err)
	}
	if err := os.Rename(tmpKey, certKeyPath); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmpCert, certFilePath); err != nil {
		return fail(err)
	}
	key, exists, err := statDefaultCert(certFilePath, certKeyPath)
	if err != nil {
		return fail(err)
	}
	if !exists {
		return fail(fmt.Errorf("default certificate files missing after renewal"))
	}
	var renewAt time.Time
	if leaf := certLeaf(&cert); leaf != nil {
		renewAt = leaf.NotAfter.Add(-certRenewBefore)
	}
	return &cert, key, renewAt, nil
}

// certLeaf returns the parsed leaf certificate, nil if it cannot be parsed
func certLeaf(cert *tls.Certificate) *x509.Certificate {
	if cert.Leaf != nil {
		return cert.Leaf
	}
	if len(cert.Certificate) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}

// isServerSelfSigned returns true for the self signed default cert created by
// GenerateSelfSignedCertificate
func isServerSelfSigned(leaf *x509.Certificate) bool {
	return len(leaf.Subject.Organization) == 1 && leaf.Subject.Organization[0] == selfSignedCertOrg &&
		len(leaf.Issuer.Organization) == 1 && leaf.Issuer.Organization[0] == selfSignedCertOrg &&
		len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0
}

// isMkcertIssued returns true for a cert created by mkcert
func isMkcertIssued(leaf *x509.Certificate) bool {
	for _, org := range leaf.Issuer.Organization {
		if org == mkcertIssuerOrg {
			return true
		}
	}
	return false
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

	certExists, keyExists := fileExists(certFilePath), fileExists(certKeyPath)
	if certExists != keyExists {
		// One file of the pair is present, for example during a cert rotation.
		// mkcert is not run, it would overwrite the existing file
		d.Warn().Msgf("Incomplete certificate for domain %s: need both %s and %s, using default certificate",
			domain, certFilePath, certKeyPath)
		return nil, false
	}
	if !certExists {
		if cert, ok := d.wildcardCertificate(certDir, domain); ok {
			return cert, true
		}
		if d.mkcertPath == "" || !d.isMkcertDomain(domain) || !d.generateMkcert(domain, certFilePath, certKeyPath, false) {
			return nil, false
		}
	}

	cert, err := tls.LoadX509KeyPair(certFilePath, certKeyPath)
	if err != nil {
		d.Warn().Err(err).Msgf("error loading certificate %s for domain %s, using default certificate", certFilePath, domain)
		return nil, false
	}

	// mkcert certs are valid for a little over two years, a cert created by
	// mkcert is recreated when it is close to its expiry. The existing cert
	// is served if that fails
	if d.mkcertPath != "" && mkcertCertExpiring(&cert) && d.isMkcertDomain(domain) &&
		d.generateMkcert(domain, certFilePath, certKeyPath, true) {
		if renewed, err := tls.LoadX509KeyPair(certFilePath, certKeyPath); err == nil {
			cert = renewed
		} else {
			d.Warn().Err(err).Msgf("error loading renewed certificate %s for domain %s", certFilePath, domain)
		}
	}
	return &cert, true
}

// wildcardCertificate returns the wildcard cert for the parent domain of the
// domain, from the files _.<parent domain>.crt and .key (the file names the
// lego ACME client uses for a wildcard cert). For app.example.com, that is
// _.example.com.crt. The files are used only if the cert is valid for the
// domain
func (d *diskCertProvider) wildcardCertificate(certDir, domain string) (*tls.Certificate, bool) {
	_, parent, ok := strings.Cut(domain, ".")
	if !ok || !strings.Contains(parent, ".") || net.ParseIP(domain) != nil {
		return nil, false // no wildcard for a top level domain or an IP address
	}
	certFilePath := filepath.Join(certDir, wildcardCertLabel+"."+parent+".crt")
	certKeyPath := filepath.Join(certDir, wildcardCertLabel+"."+parent+".key")
	if !pathWithin(certDir, certFilePath) || !pathWithin(certDir, certKeyPath) || !certPairExists(certFilePath, certKeyPath) {
		return nil, false
	}
	cert, err := tls.LoadX509KeyPair(certFilePath, certKeyPath)
	if err != nil {
		d.Warn().Err(err).Msgf("error loading wildcard certificate %s for domain %s", certFilePath, domain)
		return nil, false
	}
	leaf := certLeaf(&cert)
	if leaf == nil {
		return nil, false
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		d.Warn().Err(err).Msgf("wildcard certificate %s is not valid for domain %s, ignoring it", certFilePath, domain)
		return nil, false
	}
	return &cert, true
}

// mkcertCertExpiring returns true for a cert created by mkcert which has
// expired or is close to its expiry
func mkcertCertExpiring(cert *tls.Certificate) bool {
	leaf := certLeaf(cert)
	return leaf != nil && isMkcertIssued(leaf) && !time.Now().Before(leaf.NotAfter.Add(-certRenewBefore))
}

// generateMkcert creates the cert files for the domain using mkcert. Concurrent
// handshakes for a domain share one mkcert run, and a failed run is not retried
// until mkcertFailureWait has passed. renew replaces an existing mkcert cert
// which is close to its expiry
func (d *diskCertProvider) generateMkcert(domain, certFilePath, certKeyPath string, renew bool) bool {
	if d.recentMkcertFailure(domain) {
		return false
	}
	_, err, _ := d.mkcertGroup.Do(domain, func() (any, error) {
		if certPairExists(certFilePath, certKeyPath) {
			if !renew {
				return nil, nil // created by a run which completed before this one started
			}
			if existing, err := tls.LoadX509KeyPair(certFilePath, certKeyPath); err == nil && !mkcertCertExpiring(&existing) {
				return nil, nil // renewed by a run which completed before this one started
			}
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
	return fileExists(certFilePath) && fileExists(certKeyPath)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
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
