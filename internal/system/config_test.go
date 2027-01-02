// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"strings"
	"testing"

	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

func TestServerConfig(t *testing.T) {
	c, err := NewServerConfigEmbedded()
	if err != nil {
		t.Fatalf("failed to load embedded config: %v", err)
	}

	// The default value are read from the embedded openrun.default.toml file,
	// verify if the expected values are read correctly

	// HTTP listen related settings
	testutil.AssertEqualsString(t, "http host", "127.0.0.1", c.Http.Host)
	testutil.AssertEqualsInt(t, "http port", 25222, c.Http.Port)

	// Logging related settings
	testutil.AssertEqualsString(t, "log level", "INFO", c.Log.Level)
	testutil.AssertEqualsBool(t, "console logging", false, c.Log.Console)
	testutil.AssertEqualsBool(t, "file logging", true, c.Log.File)
	testutil.AssertEqualsInt(t, "max backups", 10, c.Log.MaxBackups)
	testutil.AssertEqualsInt(t, "max size MB", 50, c.Log.MaxSizeMB)

	// Telemetry related settings
	testutil.AssertEqualsBool(t, "telemetry enabled", false, c.Telemetry.Enabled)
	testutil.AssertEqualsString(t, "telemetry service", "", c.Telemetry.ServiceName)
	testutil.AssertEqualsString(t, "telemetry endpoint", "", c.Telemetry.Endpoint)
	testutil.AssertEqualsBool(t, "telemetry traces", true, c.Telemetry.Traces)
	testutil.AssertEqualsBool(t, "telemetry metrics", true, c.Telemetry.Metrics)
	testutil.AssertEqualsBool(t, "telemetry plugin spans", false, c.Telemetry.PluginSpans)

	// Metadata related settings
	testutil.AssertEqualsString(t, "db connection", "sqlite:$OPENRUN_HOME/metadata/clace_metadata.db", c.Metadata.DBConnection)
	testutil.AssertEqualsBool(t, "auto upgrade", true, c.Metadata.AutoUpgrade)
	testutil.AssertEqualsInt(t, "sqlite journal size limit", 33554432, int(c.Metadata.SQLiteJournalSizeLimit))
	testutil.AssertEqualsInt(t, "sqlite maintenance interval", 60, c.Metadata.SQLiteMaintenanceIntervalSecs)
	testutil.AssertEqualsInt(t, "sqlite truncate checkpoint every", 10, c.Metadata.SQLiteTruncateCheckpointEvery)
	testutil.AssertEqualsInt(t, "sqlite vacuum pages", 2000, c.Metadata.SQLiteVacuumPages)

	// HTTPS listen related settings
	testutil.AssertEqualsString(t, "https host", "0.0.0.0", c.Https.Host)
	testutil.AssertEqualsInt(t, "https port", 25223, c.Https.Port)
	testutil.AssertEqualsBool(t, "https cert lookup", true, c.Https.EnableCertLookup)
	testutil.AssertEqualsString(t, "https mkcert domains", "localhost,*.localhost,127.0.0.1,*.test,*.local,*.internal,*.home.arpa", strings.Join(c.Https.MkcertDomains, ","))
	testutil.AssertEqualsString(t, "email", "", c.Https.ServiceEmail)
	testutil.AssertEqualsBool(t, "https staging", true, c.Https.UseStaging)
	testutil.AssertEqualsString(t, "acme ca url", "", c.Https.ACMECAUrl)
	testutil.AssertEqualsString(t, "dns challenge script", "", c.Https.DNSChallengeScript)
	testutil.AssertEqualsInt(t, "dns challenge domains", 0, len(c.Https.DNSChallengeDomains))
	testutil.AssertEqualsBool(t, "dns challenge on demand", true, c.Https.DNSChallengeOnDemand)
	testutil.AssertEqualsBool(t, "dns challenge log output", false, c.Https.DNSChallengeLogOutput)
	testutil.AssertEqualsString(t, "dns challenge script timeout", "60s", c.Https.DNSChallengeScriptTimeout)
	testutil.AssertEqualsString(t, "dns propagation timeout", "2m", c.Https.DNSPropagationTimeout)
	testutil.AssertEqualsString(t, "dns propagation delay", "0s", c.Https.DNSPropagationDelay)
	testutil.AssertEqualsString(t, "acme ca cert", "", c.Https.ACMECACert)
	testutil.AssertEqualsString(t, "acme eab key id", "", c.Https.ACMEEABKeyId)
	testutil.AssertEqualsString(t, "acme eab mac key", "", c.Https.ACMEEABMacKey)
	testutil.AssertEqualsBool(t, "enable http challenge", false, c.Https.EnableHTTPChallenge)
	testutil.AssertEqualsString(t, "cache", "$OPENRUN_HOME/config/certificates", c.Https.CertLocation)

	// System settings
	testutil.AssertEqualsString(t, "tailwind command", "tailwindcss", c.System.TailwindCSSCommand)
	testutil.AssertEqualsInt(t, "tailwind version", types.TailwindVersionDefault, c.System.TailwindVersion)
	testutil.AssertEqualsString(t, "daisyui url", "https://github.com/saadeghi/daisyui/releases/download/v5.6.10/daisyui.js", c.System.DaisyUIURL)
	testutil.AssertEqualsString(t, "daisyui theme url", "https://github.com/saadeghi/daisyui/releases/download/v5.6.10/daisyui-theme.js", c.System.DaisyUIThemeURL)
	testutil.AssertEqualsInt(t, "file debounce", 300, c.System.FileWatcherDebounceMillis)
	testutil.AssertEqualsString(t, "node path", "", c.System.NodePath)
	testutil.AssertEqualsString(t, "default domain", "localhost", c.System.DefaultDomain)
	testutil.AssertEqualsString(t, "default stage domain", "stage", c.System.DefaultStageDomain)
	testutil.AssertEqualsString(t, "stage at", "domain_suffix", c.System.StageAt)
	testutil.AssertEqualsInt(t, "max concurrent builds", 1, c.System.MaxConcurrentBuilds)
	testutil.AssertEqualsInt(t, "max build wait secs", 120, c.System.MaxBuildWaitSecs)
	testutil.AssertEqualsInt(t, "file workers", 4, c.System.FileWorkers)
	testutil.AssertEqualsBool(t, "fallback unknown domains", false, c.System.FallbackUnknownDomains)
	testutil.AssertEqualsInt(t, "forward auth timeout", 30, c.System.ForwardAuthTimeoutSecs)
	testutil.AssertEqualsInt(t, "git operation timeout", 600, c.System.GitOperationTimeoutSecs)

	// Global Settings
	testutil.AssertEqualsString(t, "server uri", "$OPENRUN_HOME/run/openrun.sock", c.ServerUri)
	testutil.AssertEqualsString(t, "admin user", "admin", c.AdminUser)

	// Security Settings
	testutil.AssertEqualsBool(t, "api rest enable", false, c.Api.Rest.Enable)
	testutil.AssertEqualsBool(t, "api mcp enable", false, c.Api.MCP.Enable)
	testutil.AssertEqualsInt(t, "api rest auth", 1, len(c.Api.Rest.Auth))
	testutil.AssertEqualsInt(t, "api mcp auth", 1, len(c.Api.MCP.Auth))
	testutil.AssertEqualsString(t, "admin password bcrypt", "", c.Security.AdminPasswordBcrypt)
	testutil.AssertEqualsInt(t, "trusted proxies", 0, len(c.Security.TrustedProxies))
	testutil.AssertEqualsInt(t, "allowed mounts", 1, len(c.Security.AllowedMounts))
	testutil.AssertEqualsString(t, "allowed mount", "$OPENRUN_HOME/mounts", c.Security.AllowedMounts[0])

	// Container Settings
	testutil.AssertEqualsString(t, "command", "auto", c.System.ContainerCommand)
	testutil.AssertEqualsInt(t, "stale container cleanup interval", 5, c.System.StaleContainerCleanupIntervalMins)

	// App CORS default Settings
	testutil.AssertEqualsString(t, "cors origin", "", c.AppConfig.CORS.AllowOrigin)
	testutil.AssertEqualsString(t, "cors headers", "DNT,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization,X-Requested-With", c.AppConfig.CORS.AllowHeaders)
	testutil.AssertEqualsString(t, "cors methods", "*", c.AppConfig.CORS.AllowMethods)
	testutil.AssertEqualsString(t, "cors credentials", "false", c.AppConfig.CORS.AllowCredentials)
	testutil.AssertEqualsString(t, "cors methods", "2678400", c.AppConfig.CORS.MaxAge)

	// Container Settings
	testutil.AssertEqualsString(t, "health", "/", c.AppConfig.Container.HealthUrl)
	testutil.AssertEqualsInt(t, "attempts", 30, c.AppConfig.Container.HealthAttemptsAfterStartup)
	testutil.AssertEqualsInt(t, "timeout", 5, c.AppConfig.Container.HealthTimeoutSecs)
	testutil.AssertEqualsInt(t, "deploy probe period", 1, c.AppConfig.Container.DeployProbePeriodSecs)
	testutil.AssertEqualsInt(t, "deploy health attempts", 75, c.AppConfig.Container.DeployHealthAttempts)
	testutil.AssertEqualsInt(t, "deploy progress deadline", 0, c.AppConfig.Container.DeployProgressDeadlineSecs)
	testutil.AssertEqualsInt(t, "idle", 180, c.AppConfig.Container.IdleShutdownSecs)
	testutil.AssertEqualsInt(t, "idle bytes high watermark", 1500, c.AppConfig.Container.IdleBytesHighWatermark)
	testutil.AssertEqualsInt(t, "status interval", 20, c.AppConfig.Container.StatusCheckIntervalSecs)
	testutil.AssertEqualsInt(t, "status attempts", 10, c.AppConfig.Container.StatusHealthAttempts)

	testutil.AssertEqualsInt(t, "proxy max idle", 250, c.AppConfig.Proxy.MaxIdleConns)
	testutil.AssertEqualsInt(t, "proxy idle timeout", 15, c.AppConfig.Proxy.IdleConnTimeoutSecs)
	testutil.AssertEqualsBool(t, "proxy disable compression", true, c.AppConfig.Proxy.DisableCompression)
	testutil.AssertEqualsString(t, "secrets provider", "env", c.AppConfig.Security.DefaultSecretsProvider)
	testutil.AssertEqualsInt(t, "default permissions", 3, len(c.Permissions.Allow))
	testutil.AssertEqualsInt(t, "default container secrets", 0, len(c.Permissions.Allow[1].Secrets))
	testutil.AssertEqualsString(t, "default http plugin", "http.in", c.Permissions.Allow[2].Plugin)
	testutil.AssertEqualsInt(t, "default http secrets", 0, len(c.Permissions.Allow[2].Secrets))
	testutil.AssertEqualsInt(t, "default disallow", 0, len(c.Permissions.Disallow))
	testutil.AssertEqualsInt(t, "default allowed exec commands", 0, len(c.Security.AllowedExecCommands))
	testutil.AssertEqualsInt(t, "default allowed exec env", 0, len(c.Security.AllowedExecEnv))

	testutil.AssertEqualsString(t, "kubernetes namespace", "openrun", c.Kubernetes.Namespace)
	testutil.AssertEqualsString(t, "builder mode", "auto", c.Builder.Mode)
	testutil.AssertEqualsString(t, "kaniko image", "ghcr.io/kaniko-build/dist/chainguard-dev-kaniko/executor:v1.25.3-slim", c.Builder.KanikoImage)
	testutil.AssertEqualsBool(t, "kaniko cache", true, c.Builder.KanikoCache)
	testutil.AssertEqualsString(t, "kaniko cache repo", "", c.Builder.KanikoCacheRepo)
	testutil.AssertEqualsString(t, "list apps title", "OpenRun Apps", c.System.ListAppsTitle)
	testutil.AssertEqualsBool(t, "show hosted with", true, c.System.ShowHostedWith)
}

func TestClientConfig(t *testing.T) {
	c, err := NewClientConfigEmbedded()
	if err != nil {
		t.Fatalf("failed to load embedded config: %v", err)
	}
	testutil.AssertEqualsBool(t, "cert check", false, c.Client.SkipCertCheck)
	testutil.AssertEqualsString(t, "api key", "", c.Client.ApiKey)
	testutil.AssertEqualsString(t, "server uri", "$OPENRUN_HOME/run/openrun.sock", c.ServerUri)
	testutil.AssertEqualsString(t, "admin user", "admin", c.AdminUser)
	testutil.AssertEqualsString(t, "default format", "basic", c.Client.DefaultFormat)
}

func TestServerConfigTailwindVersionValidation(t *testing.T) {
	var config types.ServerConfig
	err := LoadServerConfig(`
[system]
tailwind_version = 2
`, &config)
	testutil.AssertErrorContains(t, err, "tailwind_version must be >= 3")
}

func TestServerConfigTailwindVersionDefault(t *testing.T) {
	var config types.ServerConfig
	err := LoadServerConfig(`
[system]
tailwindcss_command = "tailwindcss"
`, &config)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "tailwind version", types.TailwindVersionDefault, config.System.TailwindVersion)
}

// TestLoadServerConfigTrimsOrigins: the origin settings lose a trailing
// slash (and surrounding space) at load, so every consumer concatenating
// /_openrun/... paths onto them gets a single slash
func TestLoadServerConfigTrimsOrigins(t *testing.T) {
	var config types.ServerConfig
	err := LoadServerConfig(`
[security]
callback_url = " https://cb.example.com:25223/ "
[api]
external_url = "https://api.example.com/"
`, &config)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "callback_url", "https://cb.example.com:25223", config.Security.CallbackUrl)
	testutil.AssertEqualsString(t, "external_url", "https://api.example.com", config.Api.ExternalUrl)
}

// TestNormalizeServerConfigProgrammatic: a config built in Go (an embedder
// using pkg/api.NewServerConfig and then assigning fields) is normalized by
// server.NewServer through the same function, and a second pass on an
// already normalized config is a no-op
func TestNormalizeServerConfigProgrammatic(t *testing.T) {
	config := &types.ServerConfig{}
	config.Security.CallbackUrl = "https://sp.example/"
	config.Api.ExternalUrl = "https://api.example/"
	testutil.AssertNoError(t, NormalizeServerConfig(config))
	testutil.AssertEqualsString(t, "callback_url", "https://sp.example", config.Security.CallbackUrl)
	testutil.AssertEqualsString(t, "external_url", "https://api.example", config.Api.ExternalUrl)
	testutil.AssertNoError(t, NormalizeServerConfig(config))
	testutil.AssertEqualsString(t, "callback_url again", "https://sp.example", config.Security.CallbackUrl)
	testutil.AssertEqualsInt(t, "tailwind default", types.TailwindVersionDefault, config.System.TailwindVersion)
}
