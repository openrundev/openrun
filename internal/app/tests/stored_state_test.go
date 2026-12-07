// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"testing"

	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

const appStar = `app = ace.app("testApp", routes = [ace.api("/", handler = lambda req: "ok")])`

// newStoredStateApp creates an App as the server does for a stored app
// version, without loading its definition
func newStoredStateApp(t *testing.T, appStar string, defs []types.ActionDef, audit *types.DefinitionAudit, appConfig map[string]string) *app.App {
	t.Helper()
	logger := testutil.TestLogger()
	fileData := map[string]string{"app.star": appStar}
	sourceFS, err := appfs.NewSourceFs(logger, "", &TestWriteFS{TestReadFS: &TestReadFS{fileData: fileData}}, false)
	if err != nil {
		t.Fatalf("create source fs: %v", err)
	}
	workFS := appfs.NewWorkFs("", &TestWriteFS{TestReadFS: &TestReadFS{fileData: map[string]string{}}})
	systemConfig := testSystemConfig()
	secretManager, err := system.NewSecretManager(context.Background(),
		map[string]types.SecretConfig{"env": {}}, "env", &types.ServerConfig{})
	if err != nil {
		t.Fatalf("create secret manager: %v", err)
	}
	appEntry := &types.AppEntry{
		Id:   "app_prd_storedstate",
		Path: "/test",
		Metadata: types.AppMetadata{Loads: []string{}, Permissions: []types.Permission{}, ParamValues: map[string]string{},
			DefinitionActions: defs, DefinitionAudit: audit, AppConfig: appConfig},
	}
	a, err := app.NewApp(sourceFS, workFS, logger, appEntry, &systemConfig,
		map[string]types.PluginSettings{}, types.AppConfig{}, nil,
		secretManager.AppEvalTemplateRecord, nil, &types.ServerConfig{}, nil, []*types.Binding{})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// The state a request reads before the app is initialized is fixed when the
// App is created: a load, which another request may be running, does not
// write it
func TestAppStateBeforeLoad(t *testing.T) {
	newApp := func(t *testing.T, defs []types.ActionDef, audit *types.DefinitionAudit, appConfig map[string]string) *app.App {
		return newStoredStateApp(t, appStar, defs, audit, appConfig)
	}

	unknown := newApp(t, nil, nil, nil)
	if unknown.IsLoaded() || unknown.StoredNoActions() {
		t.Fatalf("version without stored actions: loaded %t, no actions %t", unknown.IsLoaded(), unknown.StoredNoActions())
	}
	if withActions := newApp(t, []types.ActionDef{{Path: "/run"}}, nil, nil); withActions.StoredNoActions() {
		t.Fatal("version with stored actions reported as having none")
	}

	noActions := newApp(t, []types.ActionDef{}, nil, nil)
	if !noActions.StoredNoActions() {
		t.Fatal("version stored without actions not reported")
	}
	if err := noActions.Initialize(context.Background(), types.DryRunFalse); err != nil {
		t.Fatalf("initialize app: %v", err)
	}
	if mounted, known := unknown.StoredImplicitMCP(); mounted || known {
		t.Fatalf("version without stored state: implicit mcp mounted %t, known %t", mounted, known)
	}
	if mounted, known := noActions.StoredImplicitMCP(); mounted || !known {
		t.Fatalf("version without actions: implicit mcp mounted %t, known %t", mounted, known)
	}
	if stored := noActions.Metadata.DefinitionImplicitMCP; stored == nil || *stored {
		t.Fatalf("after load: stored implicit mcp %v", stored)
	}
	if !noActions.IsLoaded() || !noActions.StoredNoActions() {
		t.Fatalf("after load: loaded %t, no actions %t", noActions.IsLoaded(), noActions.StoredNoActions())
	}
}

// The audit config of an app which is not loaded comes from the stored
// metadata: a request refused before the app is initialized is audited with
// the settings of the app definition
func TestAuditConfigBeforeLoad(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name       string
		definition *types.DefinitionAudit
		appConfig  map[string]string
		wantRedact bool
		wantSkip   bool
	}{
		{"definition settings unknown: redacted", nil, nil, true, false},
		{"definition sets nothing", &types.DefinitionAudit{}, nil, false, false},
		{"definition redacts", &types.DefinitionAudit{RedactUrl: &yes}, nil, true, false},
		{"definition skips events", &types.DefinitionAudit{SkipHttpEvents: &yes}, nil, false, true},
		{"app metadata overrides the definition", &types.DefinitionAudit{RedactUrl: &yes}, map[string]string{"audit.redact_url": "false"}, false, false},
		{"app metadata overrides unknown", nil, map[string]string{"audit.redact_url": "false"}, false, false},
		{"app metadata redacts", &types.DefinitionAudit{RedactUrl: &no}, map[string]string{"audit.redact_url": "true"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := newStoredStateApp(t, appStar, nil, tc.definition, tc.appConfig).AuditConfig()
			if audit.RedactUrl != tc.wantRedact || audit.SkipHttpEvents != tc.wantSkip {
				t.Fatalf("got redact %t skip %t, want redact %t skip %t", audit.RedactUrl, audit.SkipHttpEvents, tc.wantRedact, tc.wantSkip)
			}
		})
	}

	// A load records what the definition sets, for the instances created
	// from the stored metadata later
	redacting := `app = ace.app("testApp", routes = [ace.api("/", handler = lambda req: "ok")],
	settings = {"app_config": {"audit": {"redact_url": True}}})`
	loaded := newStoredStateApp(t, redacting, nil, nil, nil)
	if err := loaded.Initialize(context.Background(), types.DryRunFalse); err != nil {
		t.Fatalf("initialize app: %v", err)
	}
	def := loaded.Metadata.DefinitionAudit
	if def == nil || def.RedactUrl == nil || !*def.RedactUrl || def.SkipHttpEvents != nil {
		t.Fatalf("definition audit settings not recorded: %+v", def)
	}
	if !loaded.AuditConfig().RedactUrl {
		t.Fatal("audit config of the loaded app does not redact")
	}
	if fresh := newStoredStateApp(t, redacting, nil, def, nil); !fresh.AuditConfig().RedactUrl || fresh.IsLoaded() {
		t.Fatal("a fresh instance does not redact before its load")
	}

	plain := newStoredStateApp(t, appStar, nil, nil, nil)
	if err := plain.Initialize(context.Background(), types.DryRunFalse); err != nil {
		t.Fatalf("initialize app: %v", err)
	}
	if def := plain.Metadata.DefinitionAudit; def == nil || def.RedactUrl != nil || plain.AuditConfig().RedactUrl {
		t.Fatalf("app without audit settings: recorded %+v, redact %t", def, plain.AuditConfig().RedactUrl)
	}
}
