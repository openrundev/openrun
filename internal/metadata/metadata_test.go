// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

func TestFileCacheCannotOpenAfterMetadataClose(t *testing.T) {
	m, closeMetadata := setupTestMetadata(t)
	defer closeMetadata()
	m.Close()
	if _, err := m.getFileCache(); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("late file cache open: %v", err)
	}
	if m.fileCache != nil {
		t.Fatal("closed metadata created a file cache pool")
	}
}

func setupTestMetadata(t *testing.T) (*Metadata, func()) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "metadata.db")
	config := &types.ServerConfig{
		Metadata: types.MetadataConfig{
			DBConnection: "sqlite:" + dbPath,
			AutoUpgrade:  true,
		},
	}
	logger := types.NewLogger(&types.LogConfig{Level: "INFO"})

	m, err := NewMetadata(logger, config)
	if err != nil {
		t.Fatalf("failed to create metadata: %v", err)
	}

	return m, func() {
		_ = m.db.Close()
	}
}

func TestMetadata_InitializationAndNotifications(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()

	var version int
	err := m.db.QueryRow("select version from version").Scan(&version)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "db version", CURRENT_DB_VERSION, version)

	if m.GetCertStorage() == nil {
		t.Fatal("expected cert storage to be initialized")
	}

	err = m.VersionUpgrade(m.config)
	testutil.AssertNoError(t, err)

	err = m.NotifyAppUpdate([]types.AppPathDomain{{Path: "/a", Domain: "example.com"}})
	testutil.AssertNoError(t, err)

	err = m.NotifyConfigUpdate()
	testutil.AssertNoError(t, err)

	tx, err := m.BeginTransaction(context.Background())
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CommitTransaction(tx))

	tx, err = m.BeginTransaction(context.Background())
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.RollbackTransaction(tx))
}

func TestMetadataHealthSQLite(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	// The pool registered maintenance under the path portion of this DSN.
	// Health must normalize supported query parameters the same way.
	m.config.Metadata.DBConnection += "?_pragma=foreign_keys(1)"

	health := m.Health(context.Background())
	if health.Status != "ok" || health.DatabaseType != "sqlite" {
		t.Fatalf("unexpected metadata health: status=%q database_type=%q", health.Status, health.DatabaseType)
	}
	if health.SQLite == nil {
		t.Fatal("sqlite metadata health metrics are missing")
	}
	if health.SQLite.DatabasePath == "" || health.SQLite.DatabaseBytes == 0 {
		t.Fatalf("sqlite file metrics are missing: %+v", health.SQLite)
	}
	if health.SQLite.CheckpointRuns == 0 || health.SQLite.LastCheckpointAt == "" {
		t.Fatalf("sqlite checkpoint metrics are missing: %+v", health.SQLite)
	}
	if health.Pool.OpenConnections == 0 {
		t.Fatalf("expected an open metadata connection: %+v", health.Pool)
	}
}

func TestMetadataHealthKeepsOpenTimeSQLitePathAfterChdir(t *testing.T) {
	startDir := t.TempDir()
	t.Chdir(startDir)
	config := &types.ServerConfig{Metadata: types.MetadataConfig{
		DBConnection: "sqlite:relative-metadata.db?_pragma=foreign_keys(1)",
		AutoUpgrade:  true,
	}}
	logger := types.NewLogger(&types.LogConfig{Level: "INFO"})
	m, err := NewMetadata(logger, config)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close() //nolint:errcheck

	// Server.Start changes the process working directory after NewMetadata.
	// Health must retain the identity used when the pool was opened.
	t.Chdir(t.TempDir())
	health := m.Health(t.Context())
	if health.SQLite == nil {
		t.Fatal("sqlite maintenance metrics disappeared after chdir")
	}
	wantPath := filepath.Join(startDir, "relative-metadata.db")
	if health.SQLite.DatabasePath != wantPath {
		t.Fatalf("database path = %q, want open-time path %q", health.SQLite.DatabasePath, wantPath)
	}
}

func TestMetadata_MigrateLinkedAppPathsBackfillsInternalApps(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metadata.db")
	db, err := sql.Open("sqlite", dbPath)
	testutil.AssertNoError(t, err)

	_, err = db.Exec(`create table version (version int, last_upgraded datetime)`)
	testutil.AssertNoError(t, err)
	_, err = db.Exec(`insert into version values (11, datetime('now'))`)
	testutil.AssertNoError(t, err)
	_, err = db.Exec(`create table apps(id text, path text, domain text, source_url text, is_dev bool, main_app text, user_id text, create_time datetime, update_time datetime, settings json, metadata json, UNIQUE(id), UNIQUE(path, domain))`)
	testutil.AssertNoError(t, err)
	// Real version 11 databases have the services and bindings tables (created
	// in the v11 migration); later migrations alter them
	_, err = db.Exec(`create table services (id text not null, name text, service_type text, is_default bool, staging text not null default '', ` +
		`config json, create_time datetime, update_time datetime, PRIMARY KEY(name, service_type), UNIQUE(id))`)
	testutil.AssertNoError(t, err)
	_, err = db.Exec(`create table bindings (id text not null, path text, source text, service_type text not null default '', ` +
		`service_name text not null default '', base_binding text not null default '', metadata json, staged_metadata json, ` +
		`create_time datetime, update_time datetime, PRIMARY KEY(path), UNIQUE(id))`)
	testutil.AssertNoError(t, err)
	_, err = db.Exec(`create table keystore(key text, value blob, create_time datetime, delete_at datetime, primary key(key))`)
	testutil.AssertNoError(t, err)
	_, err = db.Exec(`create table app_files(appid text, version int, name text, sha text, uncompressed_size int, create_time datetime, primary key(appid, version, name))`)
	testutil.AssertNoError(t, err)
	// Real version 11 databases have the config table (created in the v6
	// migration); the v26 RBAC migration reads it
	_, err = db.Exec(`create table config(version_id text, user_id text, update_time datetime, config json)`)
	testutil.AssertNoError(t, err)
	_, err = db.Exec(`insert into apps(id, path, domain, source_url, is_dev, main_app, user_id, create_time, update_time, settings, metadata) values
		('app_prd_1', '/prod', '', 'https://example.com/repo.git', false, '', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_prd_abc', '/abc', '', 'https://example.com/repo.git', false, '', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_prd_domain_root', '', 'def', 'https://example.com/repo.git', false, '', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_prd_domain_abc', '/abc', 'def', 'https://example.com/repo.git', false, '', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_dev_1', '/dev', '', '/tmp/dev', true, '', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_stg_1', '/prod_cl_stage', '', 'https://example.com/repo.git', false, 'app_prd_1', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_pre_1', '/prod_cl_preview_abc123', '', 'https://example.com/repo.git', false, 'app_prd_1', 'u1', datetime('now'), datetime('now'), '{}', '{}'),
		('app_pre_2', '/legacy_preview', '', 'https://example.com/repo.git', false, 'app_prd_1', 'u1', datetime('now'), datetime('now'), '{}', '{}')`)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, db.Close())

	config := &types.ServerConfig{
		Metadata: types.MetadataConfig{
			DBConnection: "sqlite:" + dbPath,
			AutoUpgrade:  true,
		},
	}
	logger := types.NewLogger(&types.LogConfig{Level: "INFO"})
	m, err := NewMetadata(logger, config)
	testutil.AssertNoError(t, err)
	defer m.db.Close() //nolint:errcheck

	var prodLinkedPath, stageLinkedPath, previewLinkedPath string
	err = m.db.QueryRow(`select linked_app_path from apps where id = 'app_prd_1'`).Scan(&prodLinkedPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "prod linked path", "/prod"+types.STAGE_SUFFIX, prodLinkedPath)

	err = m.db.QueryRow(`select linked_app_path from apps where id = 'app_prd_abc'`).Scan(&prodLinkedPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "prod linked path without domain", "/abc"+types.STAGE_SUFFIX, prodLinkedPath)

	err = m.db.QueryRow(`select linked_app_path from apps where id = 'app_prd_domain_root'`).Scan(&prodLinkedPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "prod linked path with domain and empty path", "def:/"+types.STAGE_SUFFIX, prodLinkedPath)

	err = m.db.QueryRow(`select linked_app_path from apps where id = 'app_prd_domain_abc'`).Scan(&prodLinkedPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "prod linked path with domain", "def:/abc"+types.STAGE_SUFFIX, prodLinkedPath)

	err = m.db.QueryRow(`select linked_app_path from apps where id = 'app_stg_1'`).Scan(&stageLinkedPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "stage linked path", "/prod", stageLinkedPath)

	err = m.db.QueryRow(`select linked_app_path from apps where id = 'app_pre_1'`).Scan(&previewLinkedPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "preview linked path", "/prod", previewLinkedPath)

	prod, err := m.GetAppEntry(context.Background(), types.CreateAppPathDomain("/prod", ""))
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "prod linked path", "/prod"+types.STAGE_SUFFIX, prod.LinkedAppPath)

	dev, err := m.GetAppEntry(context.Background(), types.CreateAppPathDomain("/dev", ""))
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "dev linked path", "", dev.LinkedAppPath)

	tx, err := m.BeginTransaction(context.Background())
	testutil.AssertNoError(t, err)
	linkedApps, err := m.GetLinkedApps(context.Background(), tx, types.AppId("app_prd_1"))
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "linked app count", 3, len(linkedApps))
	testutil.AssertNoError(t, tx.Rollback())
}

func TestFileStoreRejectsSymlinksInSource(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()

	ctx := context.Background()
	sourceDir := t.TempDir()
	externalDir := t.TempDir()
	externalFile := filepath.Join(externalDir, "secret.txt")
	if err := os.WriteFile(externalFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write external file: %v", err)
	}

	if err := os.WriteFile(filepath.Join(sourceDir, "app.star"), []byte("app = ace.app(\"test\")\n"), 0o600); err != nil {
		t.Fatalf("write app file: %v", err)
	}
	if err := os.Symlink(externalFile, filepath.Join(sourceDir, "leak.txt")); err != nil {
		t.Skipf("symlink unsupported in test environment: %v", err)
	}

	appEntry := &types.AppEntry{
		Id:        types.AppId(types.ID_PREFIX_APP_PROD + "symlinktest"),
		Path:      "/symlink",
		Domain:    "example.com",
		SourceUrl: sourceDir,
		UserID:    "u1",
		Metadata: types.AppMetadata{
			SpecFiles: &types.SpecFiles{},
		},
	}

	tx, err := m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CreateApp(ctx, tx, appEntry))

	fileStore, err := NewFileStore(appEntry.Id, 0, m, tx)
	testutil.AssertNoError(t, err)

	err = fileStore.AddAppVersionDisk(ctx, tx, types.AppMetadata{
		VersionMetadata: types.VersionMetadata{
			Version: 1,
		},
	}, sourceDir)
	if err == nil {
		t.Fatal("expected symlinked source file to be rejected")
	}
	if !strings.Contains(err.Error(), "symlinks are not allowed") {
		t.Fatalf("unexpected error: %v", err)
	}

	testutil.AssertNoError(t, tx.Rollback())
}

func TestFileStoreSkipsSocketInSource(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()

	ctx := context.Background()
	sourceDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceDir, "app.star"), []byte("app = ace.app(\"test\")\n"), 0o600); err != nil {
		t.Fatalf("write app file: %v", err)
	}

	runDir := filepath.Join(sourceDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("create run dir: %v", err)
	}
	socketPath := filepath.Join(runDir, "openrun.sock")
	socket, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Skipf("unix sockets unsupported in test environment: %v", err)
	}
	defer socket.Close() //nolint:errcheck

	appEntry := &types.AppEntry{
		Id:        types.AppId(types.ID_PREFIX_APP_PROD + "sockettest"),
		Path:      "/socket",
		Domain:    "example.com",
		SourceUrl: sourceDir,
		UserID:    "u1",
		Metadata: types.AppMetadata{
			SpecFiles: &types.SpecFiles{},
		},
	}

	tx, err := m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CreateApp(ctx, tx, appEntry))

	fileStore, err := NewFileStore(appEntry.Id, 0, m, tx)
	testutil.AssertNoError(t, err)

	err = fileStore.AddAppVersionDisk(ctx, tx, types.AppMetadata{
		VersionMetadata: types.VersionMetadata{
			Version: 1,
		},
	}, sourceDir)
	testutil.AssertNoError(t, err)

	var count int
	err = tx.QueryRowContext(ctx, `select count(*) from app_files where appid = ? and version = ? and name = ?`,
		appEntry.Id, 1, "run/openrun.sock").Scan(&count)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "socket app file count", 0, count)

	err = tx.QueryRowContext(ctx, `select count(*) from app_files where appid = ? and version = ? and name = ?`,
		appEntry.Id, 1, "app.star").Scan(&count)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "regular app file count", 1, count)

	testutil.AssertNoError(t, tx.Rollback())
}

func TestMetadata_SyncLifecycle(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	entry := &types.SyncEntry{
		Id:          "sync-1",
		Path:        "/prod",
		IsScheduled: true,
		UserID:      "u1",
		Metadata: types.SyncMetadata{
			GitBranch: "main",
			Promote:   true,
		},
		Status: types.SyncJobStatus{
			State:        "pending",
			FailureCount: 1,
		},
	}

	tx, err := m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CreateSync(ctx, tx, entry))
	testutil.AssertNoError(t, tx.Commit())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	entries, err := m.GetSyncEntries(ctx, tx)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "sync entry count", 1, len(entries))
	testutil.AssertNoError(t, tx.Rollback())

	got, err := m.GetSyncEntry(ctx, types.Transaction{}, entry.Id)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "sync path", entry.Path, got.Path)
	testutil.AssertEqualsString(t, "sync status", "pending", got.Status.State)

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	status := &types.SyncJobStatus{State: "success", CommitId: "abc123"}
	testutil.AssertNoError(t, m.UpdateSyncStatus(ctx, tx, entry.Id, status))
	testutil.AssertNoError(t, tx.Commit())

	got, err = m.GetSyncEntry(ctx, types.Transaction{}, entry.Id)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "updated sync status", "success", got.Status.State)

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	err = m.DeleteSync(ctx, tx, "missing-sync")
	testutil.AssertErrorContains(t, err, "no sync entry found with id for delete")
	testutil.AssertNoError(t, tx.Rollback())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.DeleteSync(ctx, tx, entry.Id))
	testutil.AssertNoError(t, tx.Commit())

	_, err = m.GetSyncEntry(ctx, types.Transaction{}, entry.Id)
	testutil.AssertErrorContains(t, err, "sync entry not found")
}

func TestMetadata_ServiceBindingIdsPersisted(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	service := &types.Service{
		Id:          types.ID_PREFIX_SERVICE + "test",
		Name:        "svc1",
		ServiceType: "test",
		IsDefault:   true,
		Config:      map[string]string{"url": "postgres://localhost/db"},
	}
	binding := &types.Binding{
		Id:             types.ID_PREFIX_BINDING + "test",
		Path:           "/apps/b1",
		Source:         "test/svc1",
		ServiceType:    "test",
		ServiceName:    "svc1",
		StagedMetadata: types.BindingMetadata{Config: map[string]string{"role": "reader"}},
		Metadata:       types.BindingMetadata{Config: map[string]string{"role": "reader"}},
	}

	tx, err := m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CreateService(ctx, tx, service))
	testutil.AssertNoError(t, m.CreateBinding(ctx, tx, binding))
	testutil.AssertNoError(t, tx.Commit())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	gotService, err := m.GetService(ctx, tx, service.ServiceType, service.Name)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "service id", service.Id, gotService.Id)
	gotBinding, err := m.GetBinding(ctx, tx, binding.Path)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "binding id", binding.Id, gotBinding.Id)
	testutil.AssertNoError(t, tx.Rollback())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	duplicateService := *service
	duplicateService.Name = "svc2"
	err = m.CreateService(ctx, tx, &duplicateService)
	testutil.AssertErrorContains(t, err, "error inserting service")
	testutil.AssertNoError(t, tx.Rollback())
}

func TestMetadata_ConfigAndKV(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	// The migration (version 31) seeds the initial config: the default RBAC
	// config, and no config entries (the default builtin users of earlier
	// versions are gone)
	seeded, err := m.GetConfig()
	testutil.AssertNoError(t, err)
	if seeded.VersionId == "" || len(seeded.RBAC.Grants) == 0 {
		t.Fatalf("migration must seed the initial config, got %+v", seeded)
	}
	if len(seeded.Entries) != 0 {
		t.Fatalf("seeded config must carry no entries: %+v", seeded.Entries)
	}

	configV1 := &types.DynamicConfig{
		VersionId: "v1",
		RBAC:      types.RBACConfig{},
	}
	err = m.InitConfig(ctx, "u1", configV1)
	if !errors.Is(err, ErrConfigAlreadyExists) {
		t.Fatalf("expected ErrConfigAlreadyExists, got %v", err)
	}
	testutil.AssertNoError(t, m.UpdateConfig(ctx, "u1", seeded.VersionId, configV1))

	configV2 := &types.DynamicConfig{
		VersionId: "v2",
		RBAC:      types.RBACConfig{},
	}
	err = m.UpdateConfig(ctx, "u2", "missing-version", configV2)
	testutil.AssertErrorContains(t, err, "no config entry found with version id for update")
	testutil.AssertNoError(t, m.UpdateConfig(ctx, "u2", "v1", configV2))

	gotConfig, err := m.GetConfig()
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "updated config version", "v2", gotConfig.VersionId)

	_, err = m.FetchKV(ctx, "missing-key")
	testutil.AssertErrorContains(t, err, "error fetching value")
	_, err = m.FetchKVBlob(ctx, "missing-key")
	testutil.AssertErrorContains(t, err, "error querying keystore")

	testutil.AssertNoError(t, m.StoreKV(ctx, "k1", map[string]any{"name": "openrun"}, nil))
	kv, err := m.FetchKV(ctx, "k1")
	testutil.AssertNoError(t, err)
	name, ok := kv["name"].(string)
	if !ok {
		t.Fatalf("expected string value for key name, got %#v", kv["name"])
	}
	testutil.AssertEqualsString(t, "kv value", "openrun", name)

	testutil.AssertNoError(t, m.UpdateKV(ctx, "k1", map[string]any{"name": "openrun-updated"}))
	kv, err = m.FetchKV(ctx, "k1")
	testutil.AssertNoError(t, err)
	name, ok = kv["name"].(string)
	if !ok {
		t.Fatalf("expected string value for key name, got %#v", kv["name"])
	}
	testutil.AssertEqualsString(t, "kv updated value", "openrun-updated", name)

	err = m.UpdateKVBlob(ctx, "missing-key", []byte("value"))
	testutil.AssertErrorContains(t, err, "no key entry found with key for update")

	testutil.AssertNoError(t, m.DeleteKV(ctx, "k1"))
	_, err = m.FetchKVBlob(ctx, "k1")
	testutil.AssertErrorContains(t, err, "error querying keystore")

	testutil.AssertNoError(t, m.StoreKVBlob(ctx, "bad-json", []byte("not-json"), nil))
	_, err = m.FetchKV(ctx, "bad-json")
	testutil.AssertErrorContains(t, err, "error unmarshalling value")

	_, err = m.db.ExecContext(ctx, `insert into keystore values (?, ?, datetime('now'), datetime('now', '-1 day'))`, "expired", []byte(`{"ok":true}`))
	testutil.AssertNoError(t, err)
	_, err = m.FetchKVBlob(ctx, "expired")
	testutil.AssertErrorContains(t, err, "error querying keystore")

	future := time.Now().Add(time.Hour)
	testutil.AssertNoError(t, m.UpsertKVBlob(ctx, "expired", []byte(`{"ok":true}`), &future))
	value, err := m.FetchKVBlob(ctx, "expired")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "upserted expired value", `{"ok":true}`, string(value))

	_, err = m.db.ExecContext(ctx, `insert into keystore values (?, ?, datetime('now'), datetime('now', '-1 day'))`, "expired-cleanup", []byte(`{"ok":true}`))
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CleanupExpiredKV(ctx))
	_, err = m.db.ExecContext(ctx, `insert into keystore values (?, ?, datetime('now'), datetime('now', '-1 day'))`, "expired-cleanup", []byte(`{"ok":true}`))
	testutil.AssertNoError(t, err)
	_, err = m.FetchKVBlob(ctx, "expired-cleanup")
	testutil.AssertErrorContains(t, err, "error querying keystore")
}

func TestMetadataUpgradeAddsLoadIndexes(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()

	for _, name := range []string{
		"idx_keystore_delete_at",
		"idx_apps_domain_path",
		"idx_apps_main_app_create_time",
		"idx_app_files_sha",
	} {
		_, err := m.db.Exec(`drop index ` + name)
		testutil.AssertNoError(t, err)
	}
	// Also revert the version 22 provider columns and the version 23 bindings
	// column, so the replayed migrations (which start below version 21) can
	// re-apply them
	for _, column := range []string{"provider_type", "manifest"} {
		_, err := m.db.Exec(`alter table binding_providers drop column ` + column)
		testutil.AssertNoError(t, err)
	}
	_, err := m.db.Exec(`alter table bindings drop column created_by_sync_id`)
	testutil.AssertNoError(t, err)
	// And the version 24/25 auth tables, re-created by the replayed migration
	for _, table := range []string{"credentials", "identities", "oauth_clients", "job_runs", "action_runs"} {
		_, err := m.db.Exec(`drop table ` + table)
		testutil.AssertNoError(t, err)
	}
	_, err = m.db.Exec(`update version set version=20`)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.VersionUpgrade(m.config))

	var version int
	testutil.AssertNoError(t, m.db.QueryRow(`select version from version`).Scan(&version))
	testutil.AssertEqualsInt(t, "db version", CURRENT_DB_VERSION, version)

	// The provider registry columns from version 22 are back
	var columnCount int
	testutil.AssertNoError(t, m.db.QueryRow(
		`select count(*) from pragma_table_info('binding_providers') where name in ('provider_type', 'manifest')`).Scan(&columnCount))
	testutil.AssertEqualsInt(t, "provider columns", 2, columnCount)

	indexDefinitions := map[string]string{
		"idx_keystore_delete_at":        "where delete_at is not null",
		"idx_apps_domain_path":          "apps(domain, path)",
		"idx_apps_main_app_create_time": "apps(main_app, create_time desc)",
		"idx_app_files_sha":             "app_files(sha)",
	}
	for name, want := range indexDefinitions {
		var indexSQL string
		err = m.db.QueryRow(`select sql from sqlite_master where type='index' and name=?`, name).Scan(&indexSQL)
		testutil.AssertNoError(t, err)
		if !strings.Contains(strings.ToLower(indexSQL), want) {
			t.Fatalf("index %s does not contain %q: %s", name, want, indexSQL)
		}
	}

	assertPlanUsesIndex := func(query, indexName string) {
		t.Helper()
		rows, err := m.db.Query(`explain query plan ` + query)
		testutil.AssertNoError(t, err)
		defer rows.Close() //nolint:errcheck
		usedIndex := false
		for rows.Next() {
			var id, parent, notUsed int
			var detail string
			testutil.AssertNoError(t, rows.Scan(&id, &parent, &notUsed, &detail))
			if strings.Contains(detail, indexName) {
				usedIndex = true
			}
		}
		testutil.AssertNoError(t, rows.Err())
		if !usedIndex {
			t.Fatalf("query does not use %s: %s", indexName, query)
		}
	}

	assertPlanUsesIndex(`delete from keystore where delete_at is not null and delete_at <= datetime('now')`, "idx_keystore_delete_at")
	assertPlanUsesIndex(`select path from apps where domain = 'example.com'`, "idx_apps_domain_path")
	assertPlanUsesIndex(`select id from apps where main_app = 'app_prd_1' order by create_time desc`, "idx_apps_main_app_create_time")
	assertPlanUsesIndex(`delete from files where sha not in (select distinct sha from app_files)`, "idx_app_files_sha")
}

func TestMetadata_ConfigHistoryDraftAndAtomicDelete(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	// The migration-seeded initial config is replaced by v1 (recorded in
	// history as the seeded version), then v2 replaces v1
	seeded, err := m.GetConfig()
	testutil.AssertNoError(t, err)
	v1 := &types.DynamicConfig{VersionId: "history-v1", RBAC: types.RBACConfig{Groups: map[string][]string{"g1": {"u1"}}}}
	v2 := &types.DynamicConfig{VersionId: "history-v2", RBAC: types.RBACConfig{}}
	testutil.AssertNoError(t, m.UpdateConfig(ctx, "alice", seeded.VersionId, v1))
	testutil.AssertNoError(t, m.UpdateConfig(ctx, "bob", v1.VersionId, v2))

	history, err := m.ListConfigHistory(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "history entries", 2, len(history))
	testutil.AssertEqualsString(t, "history version", v2.VersionId, history[0].VersionId)
	testutil.AssertEqualsString(t, "history user", "bob", history[0].UserId)
	testutil.AssertEqualsString(t, "older history version", v1.VersionId, history[1].VersionId)

	snapshot, err := m.GetConfigVersion(ctx, v2.VersionId)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "snapshot version", v2.VersionId, snapshot.VersionId)
	_, err = m.GetConfigVersion(ctx, "missing")
	testutil.AssertErrorContains(t, err, "not found in history")

	if _, err := m.GetConfigDraft(ctx); !errors.Is(err, ErrNoConfigDraft) {
		t.Fatalf("missing draft error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	draft := &types.ConfigDraft{
		BaseVersion: v2.VersionId, DraftVersion: "draft-1", CreatedBy: "alice", UpdatedBy: "alice",
		CreateTime: now, UpdateTime: now, RBAC: types.RBACConfig{Groups: map[string][]string{"g1": {"u1"}}},
	}
	testutil.AssertNoError(t, m.SetConfigDraft(ctx, draft))
	gotDraft, err := m.GetConfigDraft(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "draft version", draft.DraftVersion, gotDraft.DraftVersion)
	draft.DraftVersion = "draft-2"
	draft.UpdatedBy = "bob"
	testutil.AssertNoError(t, m.SetConfigDraft(ctx, draft))
	gotDraft, err = m.GetConfigDraft(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "updated draft version", "draft-2", gotDraft.DraftVersion)
	testutil.AssertNoError(t, m.DeleteConfigDraft(ctx))
	if _, err := m.GetConfigDraft(ctx); !errors.Is(err, ErrNoConfigDraft) {
		t.Fatalf("deleted draft error = %v", err)
	}

	testutil.AssertNoError(t, m.StoreKVBlob(ctx, "single-use", []byte("value"), nil))
	deleted, err := m.DeleteKVIfPresent(ctx, "single-use")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsBool(t, "first delete", true, deleted)
	deleted, err = m.DeleteKVIfPresent(ctx, "single-use")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsBool(t, "second delete", false, deleted)
}

func TestMetadata_ServiceAndBindingLifecycle(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	primary := &types.Service{
		Id: types.ID_PREFIX_SERVICE + "primary", Name: "primary", ServiceType: "postgres",
		IsDefault: true, Staging: "staging", CreatedBy: "alice", Config: map[string]string{"host": "db"},
	}
	staging := &types.Service{
		Id: types.ID_PREFIX_SERVICE + "staging", Name: "staging", ServiceType: "postgres",
		CreatedBy: "alice", Config: map[string]string{"host": "stage-db"},
	}
	tx, err := m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CreateService(ctx, tx, primary))
	testutil.AssertNoError(t, m.CreateService(ctx, tx, staging))
	testutil.AssertNoError(t, tx.Commit())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	exists, err := m.ServiceExists(ctx, tx, "postgres", "primary")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsBool(t, "service exists", true, exists)
	count, err := m.CountServices(ctx, tx, "postgres")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "service count", 2, count)
	defaultService, err := m.GetDefaultService(ctx, tx, "postgres")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "default service", "primary", defaultService.Name)
	services, err := m.ListServices(ctx, tx, "postgres", "")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "filtered services", 2, len(services))
	services, err = m.ListServices(ctx, tx, "postgres", "staging")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "name filtered services", 1, len(services))
	testutil.AssertNoError(t, tx.Rollback())

	primary.Config["host"] = "new-db"
	primary.Staging = ""
	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.UpdateService(ctx, tx, primary))
	testutil.AssertNoError(t, m.ClearServiceDefault(ctx, tx, "postgres", "staging"))
	testutil.AssertNoError(t, m.ClearServiceStaging(ctx, tx, "postgres", "staging"))
	testutil.AssertNoError(t, tx.Commit())

	missingService := &types.Service{Name: "missing", ServiceType: "postgres", Config: map[string]string{}}
	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	err = m.UpdateService(ctx, tx, missingService)
	testutil.AssertErrorContains(t, err, "no service found")
	testutil.AssertNoError(t, tx.Rollback())

	binding := &types.Binding{
		Id: types.ID_PREFIX_BINDING + "lifecycle", Path: "/bindings/main", Source: "postgres/primary",
		ServiceType: "postgres", ServiceName: "primary", CreatedBy: "alice",
		Metadata:       types.BindingMetadata{Config: map[string]string{"role": "reader"}},
		StagedMetadata: types.BindingMetadata{Config: map[string]string{"role": "stage-reader"}},
	}
	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.CreateBinding(ctx, tx, binding))
	testutil.AssertNoError(t, tx.Commit())

	binding.Source = "postgres/staging"
	binding.ServiceName = "staging"
	binding.DerivedFrom = "/bindings/base"
	binding.Metadata.Config["role"] = "writer"
	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.UpdateBinding(ctx, tx, binding))
	bindings, err := m.ListBindings(ctx, tx, binding.Source)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "source bindings", 1, len(bindings))
	testutil.AssertEqualsString(t, "updated binding source", binding.Source, bindings[0].Source)
	allBindings, err := m.ListBindings(ctx, tx, "")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "all bindings", 1, len(allBindings))
	testutil.AssertNoError(t, tx.Commit())

	missingBinding := *binding
	missingBinding.Path = "/bindings/missing"
	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	err = m.UpdateBinding(ctx, tx, &missingBinding)
	testutil.AssertErrorContains(t, err, "no binding found")
	err = m.DeleteBinding(ctx, tx, missingBinding.Path)
	testutil.AssertErrorContains(t, err, "no binding found")
	testutil.AssertNoError(t, tx.Rollback())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	testutil.AssertNoError(t, m.DeleteBinding(ctx, tx, binding.Path))
	testutil.AssertNoError(t, m.DeleteService(ctx, tx, "primary", "postgres"))
	testutil.AssertNoError(t, m.DeleteService(ctx, tx, "staging", "postgres"))
	testutil.AssertNoError(t, tx.Commit())

	tx, err = m.BeginTransaction(ctx)
	testutil.AssertNoError(t, err)
	err = m.DeleteService(ctx, tx, "missing", "postgres")
	testutil.AssertErrorContains(t, err, "no service found")
	testutil.AssertNoError(t, tx.Rollback())
}

func TestPreviewOwnerMigration(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()
	tx, err := m.BeginTransaction(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	for _, entry := range []*types.AppEntry{
		{Id: "app_prd_main", Path: "/main", UserID: "main-owner"},
		{Id: "app_pre_main", Path: "/main/preview", MainApp: "app_prd_main", UserID: "preview-creator"},
		{Id: "app_pre_orphan", Path: "/orphan", MainApp: "app_prd_deleted", UserID: "preview-creator"},
		{Id: "app_stg_main", Path: "/main/stage", MainApp: "app_prd_main", UserID: "main-owner"},
		{Id: "app_dev_builder", Path: "/builder-preview", UserID: "builder-creator"},
	} {
		if err := m.CreateApp(ctx, tx, entry); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE version SET version=27"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := m.VersionUpgrade(m.config); err != nil {
			t.Fatal(err)
		}
		for path, owner := range map[string]string{"/main": "main-owner", "/main/preview": "main-owner", "/orphan": "", "/main/stage": "main-owner", "/builder-preview": "builder-creator"} {
			entry, err := m.GetAppEntry(ctx, types.AppPathDomain{Path: path})
			if err != nil || entry.UserID != owner {
				t.Fatalf("%s owner mismatch: %+v, %v", path, entry, err)
			}
		}
	}
}

func TestGetAppVersionImageNamesListsEveryVersion(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	insert := func(version int, metadata any) {
		t.Helper()
		_, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
			`insert into app_versions (appid, previous_version, version, metadata, user_id, create_time) values (?, ?, ?, ?, ?, `+system.FuncNow(m.dbType)+")"),
			"app_prd_img", 0, version, metadata, "admin")
		if err != nil {
			t.Fatalf("insert version %d: %v", version, err)
		}
	}
	insert(1, `{"version_metadata":{"version":1}}`)
	insert(2, `{"version_metadata":{"version":2,"image_name":"cli-img:abc"}}`)
	insert(3, nil)
	// Another app's versions are not listed
	_, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into app_versions (appid, previous_version, version, metadata, user_id, create_time) values (?, ?, ?, ?, ?, `+system.FuncNow(m.dbType)+")"),
		"app_prd_other", 0, 1, `{"version_metadata":{"version":1,"image_name":"cli-other:abc"}}`, "admin")
	if err != nil {
		t.Fatalf("insert other app version: %v", err)
	}

	images, err := m.GetAppVersionImageNames(ctx, "app_prd_img")
	if err != nil {
		t.Fatalf("GetAppVersionImageNames: %v", err)
	}
	want := map[int]string{1: "", 2: "cli-img:abc", 3: ""}
	if len(images) != len(want) {
		t.Fatalf("images = %v, want %v", images, want)
	}
	for version, image := range want {
		if got, ok := images[version]; !ok || got != image {
			t.Fatalf("images = %v, want %v", images, want)
		}
	}
}

func TestRecordVersionImageNameUpdatesCurrentVersionOnly(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()

	entry := &types.AppEntry{Id: "app_prd_rec", Path: "/rec", Domain: "", Metadata: types.AppMetadata{
		VersionMetadata: types.VersionMetadata{Version: 2}}}
	tx, err := m.BeginTransaction(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := m.CreateApp(ctx, tx, entry); err != nil {
		t.Fatalf("create app: %v", err)
	}
	versionInsert := system.RebindQuery(m.dbType, `insert into app_versions (appid, previous_version, version, metadata, user_id, create_time) values (?, ?, ?, ?, ?, `+system.FuncNow(m.dbType)+")")
	for version, metadata := range map[int]string{1: `{"version_metadata":{"version":1,"image_name":"cli-rec:v1"}}`, 2: `{"version_metadata":{"version":2}}`} {
		if _, err := tx.ExecContext(ctx, versionInsert, entry.Id, 0, version, metadata, "admin"); err != nil {
			t.Fatalf("insert version %d: %v", version, err)
		}
	}
	if err := m.CommitTransaction(tx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if err := m.RecordVersionImageName(ctx, entry, "cli-rec:v2"); err != nil {
		t.Fatalf("RecordVersionImageName: %v", err)
	}
	images, err := m.GetAppVersionImageNames(ctx, entry.Id)
	if err != nil {
		t.Fatalf("GetAppVersionImageNames: %v", err)
	}
	if images[1] != "cli-rec:v1" || images[2] != "cli-rec:v2" {
		t.Fatalf("version images = %v, want v1 untouched and v2 recorded", images)
	}
	stored, err := m.GetAppEntry(ctx, entry.AppPathDomain())
	if err != nil {
		t.Fatalf("GetAppEntry: %v", err)
	}
	if stored.Metadata.VersionMetadata.ImageName != "cli-rec:v2" || stored.Metadata.VersionMetadata.Version != 2 {
		t.Fatalf("stored metadata = %+v, want image recorded on version 2", stored.Metadata.VersionMetadata)
	}

	// The app moved on to another version in between: nothing is written
	stale := *entry
	stale.Metadata.VersionMetadata.Version = 1
	if err := m.RecordVersionImageName(ctx, &stale, "cli-rec:stale"); err != nil {
		t.Fatalf("RecordVersionImageName stale: %v", err)
	}
	stored, _ = m.GetAppEntry(ctx, entry.AppPathDomain())
	if stored.Metadata.VersionMetadata.ImageName != "cli-rec:v2" {
		t.Fatalf("stale record changed the apps row: %+v", stored.Metadata.VersionMetadata)
	}
}

// RecordVersionImageName reads then writes the apps row in one transaction
// and relies on SQLite refusing the write when another connection committed
// after the read (busy snapshot in WAL mode), rather than overwriting the
// committed row; PostgreSQL locks the row instead. This pins that behavior
func TestSQLiteWriteAfterConcurrentCommitFails(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	ctx := context.Background()
	if _, err := m.db.ExecContext(ctx, `insert into apps(id, path, domain, metadata) values('app_prd_snap', '/snap', '', '{"version_metadata":{"version":1}}')`); err != nil {
		t.Fatalf("insert app: %v", err)
	}

	tx, err := m.BeginTransaction(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck
	var metadataStr string
	if err := tx.QueryRowContext(ctx, `select metadata from apps where path = '/snap' and domain = ''`).Scan(&metadataStr); err != nil {
		t.Fatalf("read in transaction: %v", err)
	}

	// Another connection commits a newer version in between
	if _, err := m.db.ExecContext(ctx, `update apps set metadata = '{"version_metadata":{"version":2}}' where path = '/snap' and domain = ''`); err != nil {
		t.Fatalf("concurrent update: %v", err)
	}

	_, err = tx.ExecContext(ctx, `update apps set metadata = '{"version_metadata":{"version":1,"image_name":"stale"}}' where path = '/snap' and domain = ''`)
	if err == nil {
		t.Fatal("write after a concurrent commit succeeded, the committed row would be overwritten")
	}
	tx.Rollback() //nolint:errcheck
	if err := m.db.QueryRowContext(ctx, `select metadata from apps where path = '/snap' and domain = ''`).Scan(&metadataStr); err != nil {
		t.Fatalf("read after: %v", err)
	}
	if metadataStr != `{"version_metadata":{"version":2}}` {
		t.Fatalf("stored metadata = %s, want the concurrently committed version", metadataStr)
	}
}

// A config read which is blocked in the database returns once its context is
// cancelled. The pool is limited to one connection held by a transaction, so
// the read waits like a query behind a table lock would
func TestMetadata_GetConfigContextCancelsBlockedRead(t *testing.T) {
	m, cleanup := setupTestMetadata(t)
	defer cleanup()
	m.db.SetMaxOpenConns(1)
	tx, err := m.db.BeginTx(context.Background(), nil)
	testutil.AssertNoError(t, err)
	defer tx.Rollback() //nolint:errcheck

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := m.GetConfigContext(ctx)
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("read was not blocked: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked read error = %v, want cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked read was not cancelled")
	}
}
