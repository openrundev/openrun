// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jackc/pgxlisten"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/segmentio/ksuid"

	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	_ "modernc.org/sqlite"
)

const CURRENT_DB_VERSION = 35

// pgUpgradeLockKey is the pg_advisory_xact_lock key which serializes
// VersionUpgrade across the nodes sharing a PostgreSQL metadata database
const pgUpgradeLockKey = 0x6f72_7570_6772_6465 // "orupgrde"

// ErrAppNotFound is returned when an app entry does not exist in the metadata store.
var ErrAppNotFound = errors.New("app not found")

// Metadata is the metadata persistence layer
type Metadata struct {
	*types.Logger
	certStorage        *CertStorage
	leaderElection     *LeaderElection
	config             *types.ServerConfig
	db                 *sql.DB
	dbOwner            *system.SQLiteMaintenanceOwner
	dbType             system.DBType
	sqliteDBPath       string
	pgListener         *pgxlisten.Listener
	pgListenerCancel   context.CancelFunc
	pgListenerDone     chan struct{}
	AppNotifyFunc      func(types.AppUpdatePayload)
	ConfigNotifyFunc   func(types.ConfigUpdatePayload)
	ProviderNotifyFunc func(types.ProviderUpdatePayload)
	UserNotifyFunc     func(types.UserUpdatePayload)

	// fileCache is the shared file cache, created lazily on first use. A single
	// instance is shared by all FileStores since each cache instance holds its
	// own sqlite connection pool.
	fileCacheMu  sync.Mutex // serializes lazy initialization with Close
	closed       bool
	fileCache    *FileCache
	fileCacheErr error
}

const pg_listen_channel = "openrun_events"

// NewMetadata creates a new metadata persistence layer
func NewMetadata(logger *types.Logger, config *types.ServerConfig) (*Metadata, error) {
	owner := &system.SQLiteMaintenanceOwner{}
	initializedOwner := false
	defer func() {
		if !initializedOwner {
			_ = owner.Close()
		}
	}()
	db, dbType, err := system.InitDBConnection(logger, config.Metadata.DBConnection, "metadata", system.DB_SQLITE_POSTGRES, &config.Metadata, owner)
	if err != nil {
		return nil, fmt.Errorf("error initializing db: %w", err)
	}
	sqliteDBPath := ""
	if dbType == system.DB_TYPE_SQLITE {
		sqliteDBPath, err = system.SQLiteFilePath(config.Metadata.DBConnection, "metadata")
		if err != nil {
			db.Close() //nolint:errcheck
			return nil, fmt.Errorf("error resolving metadata sqlite path: %w", err)
		}
	}

	m := &Metadata{
		Logger:       logger,
		config:       config,
		db:           db,
		dbOwner:      owner,
		dbType:       dbType,
		sqliteDBPath: sqliteDBPath,
	}
	initialized := false
	defer func() {
		if !initialized {
			// Every failure after opening the pool must release it. In
			// particular, hostname/cert/schema setup errors used to strand a
			// pool (and its driver goroutines) on each startup retry.
			db.Close() //nolint:errcheck
		}
	}()

	hostname, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("error getting hostname: %w", err)
	}
	leaderElection := NewLeaderElection(logger, m, config, string(types.CurrentServerId), hostname)
	m.leaderElection = leaderElection

	certStorage, err := NewCertStorage(context.Background(), logger, m)
	if err != nil {
		return nil, fmt.Errorf("error initializing cert storage: %w", err)
	}
	m.certStorage = certStorage

	err = m.VersionUpgrade(config)
	if err != nil {
		return nil, err
	}

	if m.dbType == system.DB_TYPE_POSTGRES {
		// Use the same env expanded connect string as the main connection pool
		_, listenConnStr, err := system.CheckConnectString(config.Metadata.DBConnection, "metadata", system.DB_SQLITE_POSTGRES)
		if err != nil {
			return nil, fmt.Errorf("error parsing db connection string: %w", err)
		}

		// Setup listener for app update notifications
		m.pgListener = &pgxlisten.Listener{
			Connect: func(ctx context.Context) (*pgx.Conn, error) {
				return pgx.Connect(ctx, listenConnStr)
			},
			LogError: func(innerCtx context.Context, err error) {
				m.Err(err).Msg("error in postgres listener")
			},
			ReconnectDelay: 2 * time.Second,
		}

		var handler pgxlisten.HandlerFunc = func(ctx context.Context, notification *pgconn.Notification, conn *pgx.Conn) (retErr error) {
			// The listener goroutine has no recover, a panic in a notify func
			// would take down the server
			defer func() {
				if r := recover(); r != nil {
					m.Error().Str("trace", string(debug.Stack())).Msgf("panic handling postgres notification: %v", r)
					retErr = fmt.Errorf("panic handling notification: %v", r)
				}
			}()
			if notification.Payload == "" {
				return nil
			}

			msg := types.NotificationMessage{}
			err := json.Unmarshal([]byte(notification.Payload), &msg)
			if err != nil {
				m.Error().Err(err).Msg("error unmarshalling notification payload")
				return err
			}

			switch msg.MessageType {
			case types.MessageTypeAppUpdate:
				updateMsg := types.AppUpdateMessage{}
				err := json.Unmarshal([]byte(notification.Payload), &updateMsg)
				if err != nil {
					m.Error().Err(err).Msg("error unmarshalling app update message")
					return err
				}
				// Called synchronously (pgxlisten serializes handler calls) so
				// updates for the same app are applied in order
				// The funcs are set by the server after NewMetadata returns,
				// a notification can arrive before that
				if m.AppNotifyFunc != nil {
					m.AppNotifyFunc(updateMsg.Payload)
				}
			case types.MessageTypeConfigUpdate:
				updateMsg := types.ConfigUpdateMessage{}
				err := json.Unmarshal([]byte(notification.Payload), &updateMsg)
				if err != nil {
					m.Error().Err(err).Msg("error unmarshalling config update message")
					return err
				}
				if m.ConfigNotifyFunc != nil {
					m.ConfigNotifyFunc(updateMsg.Payload)
				}
			case types.MessageTypeProviderUpdate:
				updateMsg := types.ProviderUpdateMessage{}
				err := json.Unmarshal([]byte(notification.Payload), &updateMsg)
				if err != nil {
					m.Error().Err(err).Msg("error unmarshalling provider update message")
					return err
				}
				if m.ProviderNotifyFunc != nil {
					m.ProviderNotifyFunc(updateMsg.Payload)
				}
			case types.MessageTypeUserUpdate:
				updateMsg := types.UserUpdateMessage{}
				err := json.Unmarshal([]byte(notification.Payload), &updateMsg)
				if err != nil {
					m.Error().Err(err).Msg("error unmarshalling user update message")
					return err
				}
				if m.UserNotifyFunc != nil {
					m.UserNotifyFunc(updateMsg.Payload)
				}
			default:
				m.Error().Msgf("unknown message type: %s", msg.MessageType)
			}

			return nil
		}

		m.pgListener.Handle(pg_listen_channel, handler)
		listenCtx, listenCancel := context.WithCancel(context.Background())
		m.pgListenerCancel = listenCancel
		m.pgListenerDone = make(chan struct{})
		go func() {
			defer close(m.pgListenerDone)
			err := m.pgListener.Listen(listenCtx)
			if err != nil && !errors.Is(err, context.Canceled) {
				m.Error().Err(err).Msg("error listening for postgres messages")
				return
			}
		}()
	}

	// Start background ownership only after every fallible initialization
	// step has completed, so an error cannot orphan the leader loop.
	m.leaderElection.StartLoop(context.Background())
	initialized = true
	initializedOwner = true
	return m, nil
}

// Health returns a point-in-time view of metadata connectivity and the
// database/sql pool. SQLite additionally exposes file sizes and the latest
// background checkpoint/vacuum measurements.
func (m *Metadata) Health(ctx context.Context) types.MetadataHealthResponse {
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	pingErr := m.db.PingContext(pingCtx)
	stats := m.db.Stats()
	response := types.MetadataHealthResponse{
		Status:            "ok",
		DatabaseType:      string(m.dbType),
		PingLatencyMillis: time.Since(started).Milliseconds(),
		Pool: types.DatabasePoolMetrics{
			MaxOpenConnections: stats.MaxOpenConnections,
			OpenConnections:    stats.OpenConnections,
			InUse:              stats.InUse,
			Idle:               stats.Idle,
			WaitCount:          stats.WaitCount,
			WaitDurationMillis: stats.WaitDuration.Milliseconds(),
			MaxIdleClosed:      stats.MaxIdleClosed,
			MaxIdleTimeClosed:  stats.MaxIdleTimeClosed,
			MaxLifetimeClosed:  stats.MaxLifetimeClosed,
		},
	}
	if pingErr != nil {
		response.Status = "unhealthy"
		response.PingError = pingErr.Error()
	}

	if m.dbType == system.DB_TYPE_SQLITE {
		if status, ok := system.GetSQLiteMaintenanceStatus(m.sqliteDBPath); ok {
			response.SQLite = &status
		}
	}
	return response
}

// IsLeader returns true if the current server is the leader
func (m *Metadata) IsLeader() bool {
	return m.leaderElection.IsLeader()
}

// DBType returns the metadata database type (sqlite or postgres)
func (m *Metadata) DBType() system.DBType {
	return m.dbType
}

// Close stops background goroutines owned by Metadata (leader election and
// the postgres listener) and closes the database connection pools.
func (m *Metadata) Close() {
	m.fileCacheMu.Lock()
	defer m.fileCacheMu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	m.leaderElection.Stop()
	m.certStorage.Close()
	if m.pgListenerCancel != nil {
		m.pgListenerCancel()
	}
	if m.pgListenerDone != nil {
		<-m.pgListenerDone
	}
	if m.fileCache != nil {
		m.fileCache.Close() //nolint:errcheck
	}
	m.db.Close() //nolint:errcheck
	if m.dbOwner != nil {
		_ = m.dbOwner.Close()
	}
}

// getFileCache returns the shared file cache, creating it on first use.
func (m *Metadata) getFileCache() (*FileCache, error) {
	m.fileCacheMu.Lock()
	defer m.fileCacheMu.Unlock()
	if m.closed {
		return nil, errors.New("metadata is closed")
	}
	if m.fileCache == nil && m.fileCacheErr == nil {
		m.fileCache, m.fileCacheErr = InitFileCache(m.Logger, m.config)
	}
	return m.fileCache, m.fileCacheErr
}

// GetCertStorage returns the cert storage implementation which persists the cert info to the database.
func (m *Metadata) GetCertStorage() certmagic.Storage {
	return m.certStorage
}

// NotifyAppUpdate sends a notification through the postgres listener that an app has been updated
func (m *Metadata) NotifyAppUpdate(appPathDomains []types.AppPathDomain) error {
	if m.dbType != system.DB_TYPE_POSTGRES {
		return nil
	}

	payload := types.AppUpdatePayload{
		AppPathDomains: appPathDomains,
		ServerId:       types.CurrentServerId,
	}

	msg := types.AppUpdateMessage{
		MessageType: types.MessageTypeAppUpdate,
		Payload:     payload,
	}

	payloadBytes, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	_, err = m.db.Exec("select pg_notify($1,$2)", pg_listen_channel, string(payloadBytes))
	return err
}

// NotifyConfigUpdate sends a notification through the postgres listener that the config has been updated
func (m *Metadata) NotifyConfigUpdate() error {
	if m.dbType != system.DB_TYPE_POSTGRES {
		return nil
	}

	payload := types.ConfigUpdatePayload{
		ServerId: types.CurrentServerId,
	}

	msg := types.ConfigUpdateMessage{
		MessageType: types.MessageTypeConfigUpdate,
		Payload:     payload,
	}

	payloadBytes, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	_, err = m.db.Exec("select pg_notify($1,$2)", pg_listen_channel, string(payloadBytes))
	return err
}

// dbQuerier is the read side shared by *sql.DB and *sql.Tx, so the schema
// checks run on the connection they are asked about
type dbQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// readDBVersion returns the schema version, 0 when the version table does
// not exist yet (a new database). Any other error is returned: a database
// which cannot be read must not be treated as new and re-initialized
func (m *Metadata) readDBVersion(ctx context.Context, q dbQuerier) (int, error) {
	exists, err := m.tableExists(ctx, q, "version")
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var version int
	if err := q.QueryRowContext(ctx, "SELECT version FROM version").Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("error reading db version: %w", err)
	}
	return version, nil
}

// checkDBVersion verifies the server can run against the schema version
func checkDBVersion(config *types.ServerConfig, version int) error {
	if version < CURRENT_DB_VERSION && !config.Metadata.AutoUpgrade {
		return fmt.Errorf("DB autoupgrade is disabled, exiting. Server %d, DB %d", CURRENT_DB_VERSION, version)
	}
	if !config.Metadata.IgnoreHigherVersion && version > CURRENT_DB_VERSION {
		return fmt.Errorf("DB version is newer than server version, upgrade OpenRun server version. Server %d, DB %d", CURRENT_DB_VERSION, version)
	}
	return nil
}

func (m *Metadata) VersionUpgrade(config *types.ServerConfig) error {
	ctx := context.Background()
	version, err := m.readDBVersion(ctx, m.db)
	if err != nil {
		return err
	}
	if err := checkDBVersion(config, version); err != nil {
		return err
	}
	if version == CURRENT_DB_VERSION {
		m.Info().Msg("DB version is current")
		return nil
	}

	tx, err := m.BeginTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if m.dbType == system.DB_TYPE_POSTGRES {
		// Nodes sharing one database start together (a rolling deploy, a
		// replica set): only one may run the upgrade. The transaction level
		// advisory lock is released with the commit or rollback
		if _, err := tx.ExecContext(ctx, `select pg_advisory_xact_lock($1)`, int64(pgUpgradeLockKey)); err != nil {
			return fmt.Errorf("error acquiring db upgrade lock: %w", err)
		}
	}

	// Re-read inside the transaction (under the lock on PostgreSQL): another
	// node may have upgraded the schema while this one waited
	version, err = m.readDBVersion(ctx, tx)
	if err != nil {
		return err
	}
	if err := checkDBVersion(config, version); err != nil {
		return err
	}
	if version == CURRENT_DB_VERSION {
		m.Info().Msg("DB version is current, upgraded concurrently")
		return nil
	}

	if version < 1 {
		m.Info().Msg("No version, initializing")
		if _, err := tx.ExecContext(ctx, `create table version (version int, last_upgraded `+system.MapDataType(m.dbType, "datetime")+")"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into version (version, last_upgraded) values (1,`+system.FuncNow(m.dbType)+")"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `create table apps(id text, path text, domain text, source_url text, is_dev bool, main_app text, user_id text, create_time `+system.MapDataType(m.dbType, "datetime")+", update_time "+system.MapDataType(m.dbType, "datetime")+", settings json, metadata json, UNIQUE(id), UNIQUE(path, domain))"); err != nil {
			return err
		}
	}

	if version < 2 {
		m.Info().Msg("Upgrading to version 2")
		if err := m.initFileTables(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=2, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 3 {
		m.Info().Msg("Upgrading to version 3")

		if _, err := tx.ExecContext(ctx, `alter table app_versions add column previous_version int default 0`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=3, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 4 {
		m.Info().Msg("Upgrading to version 4")
		if _, err := tx.ExecContext(ctx, `create table sync(id text, path text, is_scheduled bool, user_id text, create_time `+system.MapDataType(m.dbType, "datetime")+", metadata json, PRIMARY KEY(id))"); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=4, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 5 {
		m.Info().Msg("Upgrading to version 5")
		if _, err := tx.ExecContext(ctx, `alter table sync add column status json`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=5, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 6 {
		m.Info().Msg("Upgrading to version 6")
		if _, err := tx.ExecContext(ctx, `create table config(version_id text, user_id text, update_time `+system.MapDataType(m.dbType, "datetime")+", config json)"); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=6, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 7 {
		m.Info().Msg("Upgrading to version 7")
		if _, err := tx.ExecContext(ctx, `create table keystore(key text, value `+system.MapDataType(m.dbType, "blob")+
			`, create_time `+system.MapDataType(m.dbType, "datetime")+`, delete_at `+system.MapDataType(m.dbType, "datetime")+`, PRIMARY KEY(key))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=7, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 8 {
		m.Info().Msg("Upgrading to version 8")
		err := m.migrateAuthSettings(ctx, tx)
		if err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=8, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 9 {
		m.Info().Msg("Upgrading to version 9")
		if err := m.certStorage.createTables(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=9, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 10 {
		m.Info().Msg("Upgrading to version 10")
		if err := m.leaderElection.CreateTables(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=10, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 11 {
		m.Info().Msg("Upgrading to version 11")
		if err := m.createServiceBindings(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=11, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 12 {
		m.Info().Msg("Upgrading to version 12")
		if err := m.migrateLinkedAppPaths(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=12, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 13 {
		m.Info().Msg("Upgrading to version 13")
		if _, err := tx.ExecContext(ctx, `alter table bindings add column created_by text not null default ''`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=13, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 14 {
		m.Info().Msg("Upgrading to version 14")
		if _, err := tx.ExecContext(ctx, `create table config_history (version_id text not null, user_id text, `+
			`update_time `+system.MapDataType(m.dbType, "datetime")+`, config json, PRIMARY KEY(version_id))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=14, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 15 {
		m.Info().Msg("Upgrading to version 15")
		if _, err := tx.ExecContext(ctx, `create table config_draft (id int primary key check(id=1), draft json)`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=15, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 16 {
		m.Info().Msg("Upgrading to version 16")
		if _, err := tx.ExecContext(ctx, `create table secrets (name text not null, value `+system.MapDataType(m.dbType, "blob")+
			`, nonce `+system.MapDataType(m.dbType, "blob")+`, key_id text, created_by text, create_time `+
			system.MapDataType(m.dbType, "datetime")+`, update_time `+system.MapDataType(m.dbType, "datetime")+
			`, metadata json, PRIMARY KEY(name))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=16, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 17 {
		m.Info().Msg("Upgrading to version 17")
		if _, err := tx.ExecContext(ctx, `create table builder_sessions(id text, user_id text, name text, spec text, agent text, preset text, edit_app text, edit_version int, status text, `+
			`workspace_dir text, preview_path text, publish_path text, create_time `+system.MapDataType(m.dbType, "datetime")+
			`, update_time `+system.MapDataType(m.dbType, "datetime")+`, PRIMARY KEY(id))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `create table builder_activity(id text, session_id text, user_id text, create_time `+
			system.MapDataType(m.dbType, "datetime")+`, kind text, content text, metadata json, PRIMARY KEY(id))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `create index idx_builder_activity_session on builder_activity(session_id, id)`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=17, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 18 {
		m.Info().Msg("Upgrading to version 18")
		if _, err := tx.ExecContext(ctx, `alter table services add column created_by text not null default ''`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=18, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 19 {
		m.Info().Msg("Upgrading to version 19")
		if _, err := tx.ExecContext(ctx, `create table binding_providers (name text not null, version text not null default '', `+
			`source_url text not null default '', checksums json, service_types json, created_by text not null default '', `+
			`create_time `+system.MapDataType(m.dbType, "datetime")+`, update_time `+system.MapDataType(m.dbType, "datetime")+
			`, PRIMARY KEY(name))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=19, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 20 {
		m.Info().Msg("Upgrading to version 20")
		// builder prompt presets became builder profiles
		if _, err := tx.ExecContext(ctx, `alter table builder_sessions rename column preset to profile`); err != nil {
			return err
		}

		// services auto-bound to a builder session's app (json array)
		if _, err := tx.ExecContext(ctx, `alter table builder_sessions add column services json`); err != nil {
			return err
		}

		// agent-side ACP session id, for conversation restore on resume
		if _, err := tx.ExecContext(ctx, `alter table builder_sessions add column acp_session_id text`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=20, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 21 {
		m.Info().Msg("Upgrading to version 21")
		// Most keystore rows are sessions and short-lived authentication state.
		// Keep the index partial so permanent KV entries do not consume index
		// space while the periodic expiry DELETE remains a range scan.
		if _, err := tx.ExecContext(ctx, `create index idx_keystore_delete_at on keystore(delete_at) where delete_at is not null`); err != nil {
			return err
		}
		// Authentication resolves all apps for a domain. The existing unique
		// index is ordered (path, domain), so it cannot seek by domain alone.
		if _, err := tx.ExecContext(ctx, `create index idx_apps_domain_path on apps(domain, path)`); err != nil {
			return err
		}
		// Linked-app lookups filter by main_app, while the main app listing also
		// orders those rows by creation time.
		if _, err := tx.ExecContext(ctx, `create index idx_apps_main_app_create_time on apps(main_app, create_time desc)`); err != nil {
			return err
		}
		// Orphan file cleanup needs the set of referenced hashes. Without this
		// index SQLite scans app_files and builds a temporary DISTINCT B-tree.
		if _, err := tx.ExecContext(ctx, `create index idx_app_files_sha on app_files(sha)`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=21, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 22 {
		m.Info().Msg("Upgrading to version 22")
		// Generalize the provider registry to multiple provider kinds: the
		// provider_type column distinguishes binding providers (existing rows,
		// hence the default) from plugin providers and future kinds, and the
		// manifest column caches the kind-specific Describe payload (module
		// manifests for plugin providers) so registration on every replica
		// works without launching the provider.
		if _, err := tx.ExecContext(ctx, `alter table binding_providers add column provider_type text not null default 'binding'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `alter table binding_providers add column manifest `+system.MapDataType(m.dbType, "json")); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=22, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 23 {
		m.Info().Msg("Upgrading to version 23")
		// Track the sync entry that created a binding (apps carry the same in
		// their metadata JSON), so a prune-enabled sync deletes only the
		// resources it created itself
		if _, err := tx.ExecContext(ctx, `alter table bindings add column created_by_sync_id text not null default ''`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=23, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 24 {
		m.Info().Msg("Upgrading to version 24")
		// Remote API auth: identities holds the principals credentials map to
		// (with provider group snapshots for federated users); credentials
		// holds hashed API keys (PATs) and, later, OAuth access/refresh
		// tokens. See docs: mcp-remote-auth design
		if _, err := tx.ExecContext(ctx, `create table identities (id text, provider text, stable_subject text, `+
			`principal_name text, groups `+system.MapDataType(m.dbType, "json")+`, `+
			`groups_observed_at `+system.MapDataType(m.dbType, "datetime")+`, `+
			`disabled_at `+system.MapDataType(m.dbType, "datetime")+`, `+
			`create_time `+system.MapDataType(m.dbType, "datetime")+`, PRIMARY KEY(id))`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `create unique index idx_identities_principal on identities (principal_name)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `create table credentials (id text, secret_hash text, type text, `+
			`identity_id text, scopes `+system.MapDataType(m.dbType, "json")+`, `+
			`resources `+system.MapDataType(m.dbType, "json")+`, description text, `+
			`oauth_client_id text default '', grant_id text default '', family_id text default '', `+
			`replaced_by_id text default '', consumed_at `+system.MapDataType(m.dbType, "datetime")+`, `+
			`revoked_at `+system.MapDataType(m.dbType, "datetime")+`, revocation_reason text default '', `+
			`expires_at `+system.MapDataType(m.dbType, "datetime")+`, created_by text, `+
			`create_time `+system.MapDataType(m.dbType, "datetime")+`, `+
			`last_used_at `+system.MapDataType(m.dbType, "datetime")+`, PRIMARY KEY(id))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=24, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 25 {
		m.Info().Msg("Upgrading to version 25")
		// OAuth dynamic client registration: public clients (PKCE only, no
		// secrets) registered by MCP clients at /_openrun/oauth/register
		if _, err := tx.ExecContext(ctx, `create table oauth_clients (id text, name text, `+
			`redirect_uris `+system.MapDataType(m.dbType, "json")+`, `+
			`create_time `+system.MapDataType(m.dbType, "datetime")+`, PRIMARY KEY(id))`); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `update version set version=25, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 26 {
		m.Info().Msg("Upgrading to version 26")
		// RBAC is now always enabled (the dynamic enabled flag is removed;
		// only the static security.unsafe_disable_rbac turns enforcement
		// off). A store where RBAC was dynamically enabled keeps its config
		// verbatim minus the removed field - no behavior change. A store
		// where it was disabled gets the default all-principals app access
		// grant appended, so app serving behavior does not change: whoever
		// can authenticate against an app keeps access
		var configStr sql.NullString
		err := tx.QueryRowContext(ctx, `select config from config`).Scan(&configStr)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if err == nil && configStr.Valid && configStr.String != "" {
			migrated, changed, migErr := migrateRBACDefaultConfig([]byte(configStr.String))
			if migErr != nil {
				// The upgrade must not be blocked on an unparseable stored
				// config; server startup fails secure onto the built-in
				// default RBAC config for that case
				m.Error().Err(migErr).Msg("could not migrate stored dynamic config for the RBAC default-enable change")
			} else if changed {
				if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
					`update config set config = ?`), string(migrated)); err != nil {
					return err
				}
				m.Info().Msg("RBAC default-enable migration: RBAC is now always on; the default app access grant was added to the dynamic config")
			}
		}

		if _, err := tx.ExecContext(ctx, `update version set version=26, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 27 {
		m.Info().Msg("Upgrading to version 27")
		if err := m.createJobTables(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=27, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 28 {
		m.Info().Msg("Upgrading to version 28")
		// A git preview has the same RBAC owner as its main app. Retain the
		// creator in historical audit/version records, not in live ownership.
		// Orphaned previews lose owner privileges instead of retaining grants
		// derived from a main app which no longer exists.
		if _, err := tx.ExecContext(ctx, `update apps set user_id = coalesce((select parent.user_id from apps parent where parent.id = apps.main_app), '') where substr(id, 1, 8) = 'app_pre_'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=28, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 29 {
		m.Info().Msg("Upgrading to version 29")
		// Federated identities carry the verified email from the login so
		// bearer-authenticated (MCP) requests get the same identity headers
		// as browser sessions. Idempotent: a database created at this
		// version and re-upgraded (tests reset the version) already has it
		exists, err := m.columnExists(ctx, tx, "identities", "email")
		if err != nil {
			return err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, `alter table identities add column email text`); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `update version set version=29, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 30 {
		m.Info().Msg("Upgrading to version 30")
		// Async action runs (arch/docs/async-actions.md). Idempotent: a
		// database created at this version and re-upgraded (tests reset the
		// version) already has the table
		exists, err := m.tableExists(ctx, tx, "action_runs")
		if err != nil {
			return err
		}
		if !exists {
			if err := m.createActionRunTables(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `update version set version=30, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 31 {
		m.Info().Msg("Upgrading to version 31")
		// A store without a dynamic config row (fresh install) gets the
		// initial row here: the default RBAC config, which the server then
		// finds at startup (its own init of the row is only a fallback).
		// Versions 31 and 32 also seeded two default builtin users (test1,
		// test2) into the config; version 33 drops them, so they are no
		// longer created here
		var configStr sql.NullString
		err := tx.QueryRowContext(ctx, `select config from config`).Scan(&configStr)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if err == sql.ErrNoRows {
			initial := InitialDynamicConfig()
			initialJson, err := json.Marshal(initial)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
				`insert into config (version_id, user_id, update_time, config) values (?, ?, `+system.FuncNow(m.dbType)+", ?)"),
				initial.VersionId, types.ADMIN_USER, string(initialJson)); err != nil {
				return err
			}
			m.Info().Msg("Dynamic config initialized with the default RBAC config")
		}
		if _, err := tx.ExecContext(ctx, `update version set version=31, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 32 {
		m.Info().Msg("Upgrading to version 32")
		// Per key options: destructive_confirm for keys which run destructive
		// MCP tools without the confirmation prompt (apikey create --confirm skip)
		// Idempotent: a database re-upgraded from an older version (tests
		// reset the version) already has it
		exists, err := m.columnExists(ctx, tx, "credentials", "options")
		if err != nil {
			return err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, `alter table credentials add column options `+system.MapDataType(m.dbType, "json")); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `update version set version=32, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 33 {
		m.Info().Msg("Upgrading to version 33")
		// Builtin users move from dynamic config entries to the
		// builtin_users table (arch/docs/builtin-users.md). Idempotent: a
		// re-run finds the table and no builtin_auth entries
		if err := m.migrateBuiltinUsersToTable(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=33, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 34 {
		m.Info().Msg("Upgrading to version 34")
		// The dynamic config table holds one row (the history is in
		// config_history). A unique index over a constant makes the database
		// enforce that, so two nodes bootstrapping one database cannot both
		// insert the initial config. Duplicates left by such a race are
		// reduced to the newest row first. Idempotent: if not exists
		if err := m.dedupeConfigRows(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `create unique index if not exists config_singleton on config ((1))`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update version set version=34, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if version < 35 {
		m.Info().Msg("Upgrading to version 35")
		// Cert locks carry an owner token so that release and lease renewal
		// act only on the lock this holder acquired. Existing rows are kept
		// with the empty default owner: in a rolling deploy an older node may
		// still be renewing a certificate under one of them, and its lock
		// stays in force until the older node releases it or its expiry
		// passes. Idempotent: the tables are created only if missing (if not
		// exists), the column likewise
		if err := m.certStorage.createTables(ctx, tx); err != nil {
			return err
		}
		exists, err := m.columnExists(ctx, tx, "cert_locks", "owner")
		if err != nil {
			return err
		}
		if !exists {
			if err := m.certStorage.addLockOwnerColumn(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `update version set version=35, last_upgraded=`+system.FuncNow(m.dbType)); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	return nil
}

// dedupeConfigRows leaves exactly one row in the config table: the newest by
// update_time, ties broken by version_id (a time-sortable ksuid). The
// survivor is read back and re-inserted after deleting all rows, so even
// fully identical duplicates collapse to one
func (m *Metadata) dedupeConfigRows(ctx context.Context, tx types.Transaction) error {
	if m.dbType == system.DB_TYPE_POSTGRES {
		// Nodes of the previous version keep serving during a rolling
		// upgrade and may write the config. Block writers (reads go on)
		// until this transaction commits, so no update lands between reading
		// the survivor and re-inserting it. SQLite needs no lock: a write
		// committed by another connection after this transaction's first
		// read makes the delete below fail (SQLITE_BUSY_SNAPSHOT) instead
		if _, err := tx.ExecContext(ctx, `lock table config in exclusive mode`); err != nil {
			return fmt.Errorf("error locking config table: %w", err)
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, `select count(*) from config`).Scan(&count); err != nil {
		return fmt.Errorf("error counting config rows: %w", err)
	}
	if count <= 1 {
		return nil
	}
	var versionId, userId sql.NullString
	var updateTime any // the driver's native value, re-inserted unchanged
	var configStr sql.NullString
	if err := tx.QueryRowContext(ctx,
		`select version_id, user_id, update_time, config from config order by update_time desc, version_id desc limit 1`).
		Scan(&versionId, &userId, &updateTime, &configStr); err != nil {
		return fmt.Errorf("error selecting the config row to keep: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `delete from config`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into config (version_id, user_id, update_time, config) values (?, ?, ?, ?)`),
		versionId, userId, updateTime, configStr); err != nil {
		return fmt.Errorf("error re-inserting the config row: %w", err)
	}
	m.Warn().Msgf("config table had %d rows, kept version %s", count, versionId.String)
	return nil
}

// NewConfigVersionId returns a fresh dynamic config version id
func NewConfigVersionId() string {
	return "ver_" + ksuid.New().String()
}

// InitialDynamicConfig is the dynamic config a fresh install starts with,
// inserted by the version 31 migration: a new version id and the default
// RBAC config (enforcement always on, the default grant reproduces
// authenticated => app access)
func InitialDynamicConfig() *types.DynamicConfig {
	return &types.DynamicConfig{VersionId: NewConfigVersionId(), RBAC: *rbac.DefaultConfig()}
}

// migrateRBACDefaultConfig rewrites the stored dynamic config JSON for the

// always-on RBAC model: the legacy rbac.enabled field is dropped, and when it
// was not true (RBAC was not being enforced) the default all-principals app
// access grant is appended, unless an equivalent grant already exists
// (idempotent). Operates on the raw JSON deliberately - the enabled field no
// longer exists on types.RBACConfig
func migrateRBACDefaultConfig(configJson []byte) ([]byte, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(configJson, &doc); err != nil {
		return nil, false, err
	}
	rbacMap, _ := doc["rbac"].(map[string]any)
	if rbacMap == nil {
		rbacMap = map[string]any{}
		doc["rbac"] = rbacMap
	}
	enabled, hadEnabled := rbacMap["enabled"].(bool)
	delete(rbacMap, "enabled")
	changed := hadEnabled

	if !enabled {
		grants, _ := rbacMap["grants"].([]any)
		defaultGrantPresent := false
		for _, entry := range grants {
			grant, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			users, _ := grant["users"].([]any)
			roles, _ := grant["roles"].([]any)
			if len(users) == 1 && users[0] == "*" && len(roles) == 1 && roles[0] == "openrun-user" {
				defaultGrantPresent = true
				break
			}
		}
		if !defaultGrantPresent {
			grantJson, err := json.Marshal(rbac.DefaultGrant())
			if err != nil {
				return nil, false, err
			}
			var grantMap map[string]any
			if err := json.Unmarshal(grantJson, &grantMap); err != nil {
				return nil, false, err
			}
			rbacMap["grants"] = append(grants, grantMap)
			changed = true
		}
	}

	if !changed {
		return configJson, false, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func (m *Metadata) initFileTables(ctx context.Context, tx types.Transaction) error {
	if _, err := tx.ExecContext(ctx, `create table files (sha text, compression_type text, content `+system.MapDataType(m.dbType, "blob")+`, create_time `+system.MapDataType(m.dbType, "datetime")+", PRIMARY KEY(sha))"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `create table app_versions (appid text, version int, user_id text, metadata json, create_time `+system.MapDataType(m.dbType, "datetime")+", PRIMARY KEY(appid, version))"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `create table app_files (appid text, version int, name text, sha text, uncompressed_size int, create_time `+system.MapDataType(m.dbType, "datetime")+", PRIMARY KEY(appid, version, name))"); err != nil {
		return err
	}

	return nil
}

type appMetadataAndSettings struct {
	path     string
	domain   string
	metadata *types.AppMetadata
	settings *types.AppSettings
}

func (m *Metadata) getAppMetadataAndSettings(ctx context.Context, tx types.Transaction) ([]appMetadataAndSettings, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, `select domain, path, settings, metadata from apps`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query()
	if err != nil {
		return nil, fmt.Errorf("error querying apps metadata: %w", err)
	}
	apps := make([]appMetadataAndSettings, 0)
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var path, domain string
		var settingsStr, metadataStr sql.NullString
		err = rows.Scan(&domain, &path, &settingsStr, &metadataStr)
		if err != nil {
			return nil, fmt.Errorf("error querying next app: %w", err)
		}

		var metadata types.AppMetadata
		var settings types.AppSettings

		if metadataStr.Valid && metadataStr.String != "" {
			err = json.Unmarshal([]byte(metadataStr.String), &metadata)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
			}
		}

		if settingsStr.Valid && settingsStr.String != "" {
			err = json.Unmarshal([]byte(settingsStr.String), &settings)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling settings: %w", err)
			}
		}

		apps = append(apps, appMetadataAndSettings{
			path:     path,
			domain:   domain,
			metadata: &metadata,
			settings: &settings,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}
	return apps, nil
}

// BindingAppUse is one app row referencing a binding: the app's own id, its
// main app id (stage/preview rows link to their main app; dev and main apps
// are their own main) and its path-domain string.
type BindingAppUse struct {
	Id         types.AppId
	MainApp    types.AppId
	PathDomain string
}

// AppsUsingBinding returns the app rows whose metadata references
// bindingPath. A stage/prod pair shows up as two rows sharing one MainApp.
func (m *Metadata) AppsUsingBinding(ctx context.Context, tx types.Transaction, bindingPath string) ([]BindingAppUse, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, `select id, path, domain, main_app, metadata from apps`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.QueryContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("error querying apps metadata: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	var users []BindingAppUse
	for rows.Next() {
		var id, path, domain string
		var mainApp, metadataStr sql.NullString
		if err := rows.Scan(&id, &path, &domain, &mainApp, &metadataStr); err != nil {
			return nil, fmt.Errorf("error querying next app: %w", err)
		}
		if !metadataStr.Valid || metadataStr.String == "" {
			continue
		}
		var appMetadata types.AppMetadata
		if err := json.Unmarshal([]byte(metadataStr.String), &appMetadata); err != nil {
			return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
		}
		if !slices.Contains(appMetadata.Bindings, bindingPath) {
			continue
		}
		main := types.AppId(id)
		if mainApp.Valid && mainApp.String != "" {
			main = types.AppId(mainApp.String)
		}
		users = append(users, BindingAppUse{
			Id:         types.AppId(id),
			MainApp:    main,
			PathDomain: types.AppPathDomain{Path: path, Domain: domain}.String(),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	return users, nil
}

// migrateAuthSettings migrates the auth settings (app auth and git auth) from the app settings to the app metadata
func (m *Metadata) migrateAuthSettings(ctx context.Context, tx types.Transaction) error {
	allApps, err := m.getAppMetadataAndSettings(ctx, tx)
	if err != nil {
		return fmt.Errorf("error getting app metadata and settings: %w", err)
	}
	for _, app := range allApps {
		//lint:ignore SA1019 this migration must read the legacy field
		app.metadata.AuthnType = app.settings.AuthnType //nolint:staticcheck // migration reads legacy data
		//lint:ignore SA1019 this migration must clear the legacy field
		app.settings.AuthnType = "" //nolint:staticcheck // migration clears legacy data
		//lint:ignore SA1019 this migration must read the legacy field
		app.metadata.GitAuthName = app.settings.GitAuthName //nolint:staticcheck // migration reads legacy data
		//lint:ignore SA1019 this migration must clear the legacy field
		app.settings.GitAuthName = "" //nolint:staticcheck // migration clears legacy data
		err := m.updateAppMetadata(ctx, tx, app.path, app.domain, app.metadata)
		if err != nil {
			return fmt.Errorf("error updating app metadata: %w", err)
		}
		err = m.updateAppSettings(ctx, tx, app.path, app.domain, app.settings)
		if err != nil {
			return fmt.Errorf("error updating app settings: %w", err)
		}
	}

	return nil
}

func (m *Metadata) CreateApp(ctx context.Context, tx types.Transaction, app *types.AppEntry) error {
	settingsJson, err := json.Marshal(app.Settings)
	if err != nil {
		return fmt.Errorf("error marshalling settings: %w", err)
	}
	metadataJson, err := json.Marshal(app.Metadata)
	if err != nil {
		return fmt.Errorf("error marshalling metadata: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`INSERT into apps(id, path, domain, main_app, linked_app_path, source_url, is_dev, user_id, create_time, update_time, settings, metadata)`+
			` values(?, ?, ?, ?, ?, ?, ?, ?, `+system.FuncNow(m.dbType)+", "+system.FuncNow(m.dbType)+", ?, ?)"),
		app.Id, app.Path, app.Domain, app.MainApp, app.LinkedAppPath, app.SourceUrl, app.IsDev, app.UserID, settingsJson, metadataJson)
	if err != nil {
		return fmt.Errorf("error inserting app: %w", err)
	}
	return nil
}

func (m *Metadata) GetAppEntry(ctx context.Context, pathDomain types.AppPathDomain) (*types.AppEntry, error) {
	tx, err := m.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	return m.GetAppEntryTx(ctx, tx, pathDomain)
}

func (m *Metadata) GetAppEntryTx(ctx context.Context, tx types.Transaction, pathDomain types.AppPathDomain) (*types.AppEntry, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, `select id, path, domain, main_app, linked_app_path, source_url, is_dev, user_id, create_time, update_time, settings, metadata from apps where path = ? and domain = ?`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	row := stmt.QueryRow(pathDomain.Path, pathDomain.Domain)
	var app types.AppEntry
	var linkedAppPath, settings, metadata sql.NullString
	err = row.Scan(&app.Id, &app.Path, &app.Domain, &app.MainApp, &linkedAppPath, &app.SourceUrl, &app.IsDev, &app.UserID, &app.CreateTime, &app.UpdateTime, &settings, &metadata)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrAppNotFound
		}
		m.Error().Err(err).Msgf("query %s %s", pathDomain.Path, pathDomain.Domain)
		return nil, fmt.Errorf("error querying app: %w", err)
	}
	if linkedAppPath.Valid {
		app.LinkedAppPath = linkedAppPath.String
	}

	if metadata.Valid && metadata.String != "" {
		err = json.Unmarshal([]byte(metadata.String), &app.Metadata)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
		}
	}

	if settings.Valid && settings.String != "" {
		err = json.Unmarshal([]byte(settings.String), &app.Settings)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling settings: %w", err)
		}
	}

	if app.Metadata.SpecFiles == nil {
		tf := make(types.SpecFiles)
		app.Metadata.SpecFiles = &tf
	}

	return &app, nil
}

func (m *Metadata) DeleteApp(ctx context.Context, tx types.Transaction, id types.AppId) error {
	if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from app_versions where appid in (select id from apps where id = ? or main_app = ?)`), id, id); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from app_files where appid in (select id from apps where id = ? or main_app = ?)`), id, id); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from apps where id = ? or main_app = ? `), id, id); err != nil {
		return fmt.Errorf("error deleting apps : %w", err)
	}

	// Clean up unused files. This can be done more aggressively, when older versions are deleted.
	// Currently done only when an app is deleted. This cleanup is across apps, not just the deleted app.
	if _, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from files where sha not in (select distinct sha from app_files)`)); err != nil {
		return err
	}

	return nil
}

func (m *Metadata) GetAppsForDomain(domain string) ([]string, error) {
	stmt, err := m.db.Prepare(system.RebindQuery(m.dbType, `select path from apps where domain = ?`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query(domain)
	if err != nil {
		return nil, fmt.Errorf("error querying domain apps: %w", err)
	}

	paths := make([]string, 0)
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var path string
		err = rows.Scan(&path)
		if err != nil {
			return nil, fmt.Errorf("error scanning domain app: %w", err)
		}
		paths = append(paths, path)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}

	return paths, nil
}

func (m *Metadata) GetAllApps(includeInternal bool) ([]types.AppInfo, error) {
	return m.GetAllAppsContext(context.Background(), includeInternal)
}

// GetAllAppsContext is the cancellable form used by background ownership
// tasks that must be joined before database shutdown.
func (m *Metadata) GetAllAppsContext(ctx context.Context, includeInternal bool) ([]types.AppInfo, error) {
	sqlStr := `select domain, path, is_dev, id, main_app, linked_app_path, settings, metadata, source_url, update_time, user_id from apps`
	if !includeInternal {
		sqlStr += ` where main_app = ''`
	}
	sqlStr += ` order by create_time desc`

	stmt, err := m.db.PrepareContext(ctx, sqlStr)
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.QueryContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("error querying all apps: %w", err)
	}
	apps := make([]types.AppInfo, 0)
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var path, domain, id, mainApp, sourceUrl string
		var isDev bool
		var linkedAppPath, settingsStr, metadataStr, userId sql.NullString
		var updateTime *time.Time
		err = rows.Scan(&domain, &path, &isDev, &id, &mainApp, &linkedAppPath, &settingsStr, &metadataStr, &sourceUrl, &updateTime, &userId)
		if err != nil {
			return nil, fmt.Errorf("error querying next app: %w", err)
		}

		var metadata types.AppMetadata
		var settings types.AppSettings

		if metadataStr.Valid && metadataStr.String != "" {
			err = json.Unmarshal([]byte(metadataStr.String), &metadata)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
			}
		}

		if settingsStr.Valid && settingsStr.String != "" {
			err = json.Unmarshal([]byte(settingsStr.String), &settings)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling settings: %w", err)
			}
		}
		linkedPath := ""
		if linkedAppPath.Valid {
			linkedPath = linkedAppPath.String
		}

		retainVersions := m.config.AppConfig.FS.RetainVersions
		if val, ok := metadata.AppConfig["fs.retain_versions"]; ok {
			if intVal, err := strconv.Atoi(val); err == nil && intVal >= 0 {
				retainVersions = intVal
			}
		}

		appInfo := types.CreateAppInfo(types.AppId(id), metadata.Name, path, domain, isDev,
			types.AppId(mainApp), linkedPath, metadata.AuthnType, sourceUrl, metadata.Spec,
			metadata.VersionMetadata.Version, metadata.VersionMetadata.GitCommit, metadata.VersionMetadata.GitMessage,
			metadata.VersionMetadata.GitBranch, types.StripQuotes(metadata.AppConfig["star_base"]), *updateTime, retainVersions,
			metadata.AppliedSyncId, userId.String)
		appInfo.CreatedBySyncId = metadata.CreatedBySyncId
		appInfo.ImageName = metadata.VersionMetadata.ImageName
		appInfo.RetainPreviousImages = m.config.AppConfig.Container.RetainPreviousImages
		if val, ok := metadata.AppConfig["container.retain_previous_images"]; ok {
			if intVal, err := strconv.Atoi(val); err == nil && intVal >= -1 {
				appInfo.RetainPreviousImages = intVal
			}
		}
		// The effective MCP config: an app with actions has the actions
		// endpoint unless it says otherwise. From the stored action
		// definitions, so nothing is loaded; not for an action sitting at
		// the endpoint path (the loaded app applies the same rule, and also
		// knows the routes)
		appInfo.HasActions = len(metadata.DefinitionActions) > 0
		appInfo.MCPDisabled = types.MCPDisabled(metadata.MCP)
		appInfo.MCP, appInfo.MCPImplicit = types.EffectiveMCP(metadata.MCP,
			appInfo.HasActions && !types.ActionsTakeMCPPath(metadata.DefinitionActions))
		apps = append(apps, appInfo)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}
	return apps, nil
}

// GetVersionUsers returns the user who created each app version, keyed by
// app id and version. Used to annotate app listings with who performed the
// last (active version) update, in one query instead of per app
func (m *Metadata) GetVersionUsers() (map[types.AppId]map[int]string, error) {
	rows, err := m.db.Query(`select appid, version, user_id from app_versions`)
	if err != nil {
		return nil, fmt.Errorf("error querying version users: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	users := map[types.AppId]map[int]string{}
	for rows.Next() {
		var appId string
		var version int
		var userId sql.NullString
		if err := rows.Scan(&appId, &version, &userId); err != nil {
			return nil, fmt.Errorf("error scanning version user: %w", err)
		}
		byVersion, ok := users[types.AppId(appId)]
		if !ok {
			byVersion = map[int]string{}
			users[types.AppId(appId)] = byVersion
		}
		byVersion[version] = userId.String
	}
	return users, rows.Err()
}

// GetLinkedApps gets all the apps linked to the given main app (staging and preview apps)
func (m *Metadata) GetLinkedApps(ctx context.Context, tx types.Transaction, mainAppId types.AppId) ([]*types.AppEntry, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, `select id, path, domain, main_app, linked_app_path, source_url, is_dev, user_id, create_time, update_time, settings, metadata from apps where main_app = ?`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query(mainAppId)
	if err != nil {
		return nil, fmt.Errorf("error querying linked apps: %w", err)
	}
	apps := make([]*types.AppEntry, 0)
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var app types.AppEntry
		var linkedAppPath, settings, metadata sql.NullString
		err = rows.Scan(&app.Id, &app.Path, &app.Domain, &app.MainApp, &linkedAppPath, &app.SourceUrl, &app.IsDev, &app.UserID, &app.CreateTime, &app.UpdateTime, &settings, &metadata)
		if err != nil {
			if err == sql.ErrNoRows {
				return apps, nil // No linked apps found, return empty slice
			}
			m.Error().Err(err).Msgf("query %s", mainAppId)
			return nil, fmt.Errorf("error querying appy: %w", err)
		}
		if linkedAppPath.Valid {
			app.LinkedAppPath = linkedAppPath.String
		}

		if metadata.Valid && metadata.String != "" {
			err = json.Unmarshal([]byte(metadata.String), &app.Metadata)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
			}
		}

		if settings.Valid && settings.String != "" {
			err = json.Unmarshal([]byte(settings.String), &app.Settings)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling settings: %w", err)
			}
		}

		apps = append(apps, &app)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}

	return apps, nil
}

func (m *Metadata) UpdateSourceUrl(ctx context.Context, tx types.Transaction, app *types.AppEntry) error {
	_, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, `UPDATE apps set source_url = ? where path = ? and domain = ?`), app.SourceUrl, app.Path, app.Domain)
	if err != nil {
		return fmt.Errorf("error updating app source url: %w", err)
	}
	return nil
}

func (m *Metadata) UpdateAppMetadata(ctx context.Context, tx types.Transaction, app *types.AppEntry) error {
	err := m.updateAppMetadata(ctx, tx, app.Path, app.Domain, &app.Metadata)
	if err != nil {
		return fmt.Errorf("error updating app metadata: %w", err)
	}

	metadataJson, err := json.Marshal(app.Metadata)
	if err != nil {
		return fmt.Errorf("error marshalling metadata: %w", err)
	}

	if strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_PROD) || strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_STAGE) {
		_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType, `UPDATE app_versions set metadata = ? where appid = ? and version = ?`), string(metadataJson), app.Id, app.Metadata.VersionMetadata.Version)
		if err != nil {
			return fmt.Errorf("error updating app metadata: %w", err)
		}
	}

	return nil
}

func (m *Metadata) updateAppMetadata(ctx context.Context, tx types.Transaction, path, domain string, metadata *types.AppMetadata) error {
	metadataJson, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("error marshalling metadata: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType, `UPDATE apps set metadata = ?, update_time = `+system.FuncNow(m.dbType)+` where path = ? and domain = ?`), string(metadataJson), path, domain)
	if err != nil {
		return fmt.Errorf("error updating app metadata: %w", err)
	}

	return nil
}

func (m *Metadata) UpdateAppSettings(ctx context.Context, tx types.Transaction, app *types.AppEntry) error {
	return m.updateAppSettings(ctx, tx, app.Path, app.Domain, &app.Settings)
}

func (m *Metadata) updateAppSettings(ctx context.Context, tx types.Transaction, path, domain string, settings *types.AppSettings) error {
	settingsJson, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("error marshalling settings: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType, `UPDATE apps set settings = ?, update_time = `+system.FuncNow(m.dbType)+` where path = ? and domain = ?`), string(settingsJson), path, domain)
	if err != nil {
		return fmt.Errorf("error updating app settings: %w", err)
	}

	return nil
}

func (m *Metadata) CreateSync(ctx context.Context, tx types.Transaction, sync *types.SyncEntry) error {
	metadataJson, err := json.Marshal(sync.Metadata)
	if err != nil {
		return fmt.Errorf("error marshalling metadata: %w", err)
	}

	statusJson, err := json.Marshal(sync.Status)
	if err != nil {
		return fmt.Errorf("error marshalling status: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType, `INSERT into sync(id, path, is_scheduled, user_id, create_time, metadata, status) values(?, ?, ?, ?, `+system.FuncNow(m.dbType)+", ?, ?)"),
		sync.Id, sync.Path, sync.IsScheduled, sync.UserID, metadataJson, statusJson)
	if err != nil {
		return fmt.Errorf("error inserting sync entry: %w", err)
	}
	return nil
}

func (m *Metadata) DeleteSync(ctx context.Context, tx types.Transaction, id string) error {
	result, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from sync where id = ?`), id)
	if err != nil {
		return err
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no sync entry found with id for delete: %s", id)
	}
	return nil
}

// GetSyncEntries gets all the sync entries for the given webhook type
func (m *Metadata) GetSyncEntries(ctx context.Context, tx types.Transaction) ([]*types.SyncEntry, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, `select id, path, is_scheduled, user_id, create_time, metadata, status from sync`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query()
	if err != nil {
		return nil, fmt.Errorf("error querying sync: %w", err)
	}
	syncEntries := make([]*types.SyncEntry, 0)
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var sync types.SyncEntry
		var metadata sql.NullString
		var status sql.NullString
		err = rows.Scan(&sync.Id, &sync.Path, &sync.IsScheduled, &sync.UserID, &sync.CreateTime, &metadata, &status)
		if err != nil {
			if err == sql.ErrNoRows {
				return syncEntries, nil // No entries found, return empty slice
			}
			return nil, fmt.Errorf("error querying sync: %w", err)
		}

		if metadata.Valid && metadata.String != "" {
			err = json.Unmarshal([]byte(metadata.String), &sync.Metadata)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
			}
		}

		if status.Valid && status.String != "" {
			err = json.Unmarshal([]byte(status.String), &sync.Status)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling status: %w", err)
			}
		}

		syncEntries = append(syncEntries, &sync)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}

	return syncEntries, nil
}

func (m *Metadata) GetSyncEntry(ctx context.Context, tx types.Transaction, id string) (*types.SyncEntry, error) {
	query := system.RebindQuery(m.dbType, `select id, path, is_scheduled, user_id, create_time, metadata, status from sync where id = ?`)
	var row *sql.Row
	if tx.IsInitialized() {
		// Use the caller's transaction so uncommitted changes are visible
		row = tx.QueryRowContext(ctx, query, id)
	} else {
		row = m.db.QueryRowContext(ctx, query, id)
	}
	var sync types.SyncEntry
	var metadata, status sql.NullString
	err := row.Scan(&sync.Id, &sync.Path, &sync.IsScheduled, &sync.UserID, &sync.CreateTime, &metadata, &status)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("sync entry not found with id: " + id)
		}
		m.Error().Err(err).Msgf("query %s", id)
		return nil, fmt.Errorf("error querying sync entry: %w", err)
	}
	if metadata.Valid && metadata.String != "" {
		err = json.Unmarshal([]byte(metadata.String), &sync.Metadata)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling metadata: %w", err)
		}
	}
	if status.Valid && status.String != "" {
		err = json.Unmarshal([]byte(status.String), &sync.Status)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling status: %w", err)
		}
	}
	return &sync, nil
}

func (m *Metadata) UpdateSyncStatus(ctx context.Context, tx types.Transaction, id string, status *types.SyncJobStatus) error {
	statusJson, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("error marshalling status: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType, `UPDATE sync set status = ? where id = ?`), string(statusJson), id)
	if err != nil {
		return fmt.Errorf("error updating app status: %w", err)
	}

	return nil
}

var ErrConfigAlreadyExists = errors.New("config already exists")
var ErrConfigNotFound = errors.New("config not found")

func (m *Metadata) InitConfig(ctx context.Context, user string, dynamicConfig *types.DynamicConfig) error {
	configJson, err := json.Marshal(dynamicConfig)
	if err != nil {
		return fmt.Errorf("error marshalling dynamic config: %w", err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("error beginning transaction: %w", err)
	}

	defer tx.Rollback() //nolint:errcheck
	countResult := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType, `select count(*) from config`))
	var rowCount int
	err = countResult.Scan(&rowCount)
	if err != nil {
		return fmt.Errorf("error scanning config: %w", err)
	}
	if rowCount > 0 {
		return ErrConfigAlreadyExists
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into config (version_id, user_id, update_time, config) values (?, ?, `+system.FuncNow(m.dbType)+", ?)"),
		dynamicConfig.VersionId, user, string(configJson))
	if err != nil {
		if isUniqueViolation(err) {
			// Another node inserted the initial config between the count
			// and the insert (the config_singleton index catches it)
			return ErrConfigAlreadyExists
		}
		return fmt.Errorf("error inserting config: %w", err)
	}
	err = tx.Commit()
	if err != nil {
		return fmt.Errorf("error committing transaction: %w", err)
	}
	return nil
}

func (m *Metadata) UpdateConfig(ctx context.Context, user string, oldVersionId string, dynamicConfig *types.DynamicConfig) error {
	configJson, err := json.Marshal(dynamicConfig)
	if err != nil {
		return fmt.Errorf("error marshalling dynamic config: %w", err)
	}

	// Update the config row and append the history snapshot in one transaction
	// so the config and its history cannot diverge on a failure in between
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("error beginning transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	result, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`update config set version_id = ?, config = ?, update_time = `+system.FuncNow(m.dbType)+", user_id = ? where version_id = ?"),
		dynamicConfig.VersionId, string(configJson), user, oldVersionId)
	if err != nil {
		return fmt.Errorf("error updating config: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no config entry found with version id for update: %s", oldVersionId)
	}

	if err := m.snapshotConfig(ctx, tx, user, dynamicConfig, string(configJson)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("error committing transaction: %w", err)
	}
	return nil
}

// snapshotConfig appends the config to the history table and prunes old
// entries beyond the configured retention. The timestamp is bound from Go
// with full precision: sqlite's datetime('now') is second-precision, and
// version ids (ksuids) sort RANDOMLY within one second, so the prune's
// newest-first ordering could otherwise evict the wrong versions when
// several config changes land in the same second
func (m *Metadata) snapshotConfig(ctx context.Context, tx *sql.Tx, user string, dynamicConfig *types.DynamicConfig, configJson string) error {
	_, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into config_history (version_id, user_id, update_time, config) values (?, ?, ?, ?)`),
		dynamicConfig.VersionId, user, time.Now().UTC(), configJson)
	if err != nil {
		return fmt.Errorf("error inserting config history: %w", err)
	}

	retain := m.config.Metadata.ConfigHistoryVersions
	if retain <= 0 {
		retain = 20
	}
	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`delete from config_history where version_id not in `+
			`(select version_id from config_history order by update_time desc, version_id desc limit `+strconv.Itoa(retain)+`)`))
	if err != nil {
		return fmt.Errorf("error pruning config history: %w", err)
	}
	return nil
}

// ListConfigHistory returns the config history entries, newest first
func (m *Metadata) ListConfigHistory(ctx context.Context) ([]types.ConfigHistoryEntry, error) {
	rows, err := m.db.QueryContext(ctx,
		`select version_id, user_id, update_time from config_history order by update_time desc, version_id desc`)
	if err != nil {
		return nil, fmt.Errorf("error querying config history: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	entries := make([]types.ConfigHistoryEntry, 0)
	for rows.Next() {
		var entry types.ConfigHistoryEntry
		var userId sql.NullString
		if err := rows.Scan(&entry.VersionId, &userId, &entry.UpdateTime); err != nil {
			return nil, fmt.Errorf("error scanning config history: %w", err)
		}
		entry.UserId = userId.String
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// GetConfigVersion returns the full dynamic config snapshot for a history version
func (m *Metadata) GetConfigVersion(ctx context.Context, versionId string) (*types.DynamicConfig, error) {
	var configStr sql.NullString
	row := m.db.QueryRowContext(ctx, system.RebindQuery(m.dbType,
		`select config from config_history where version_id = ?`), versionId)
	if err := row.Scan(&configStr); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("config version %s not found in history", versionId)
		}
		return nil, fmt.Errorf("error querying config history: %w", err)
	}

	var config types.DynamicConfig
	if err := json.Unmarshal([]byte(configStr.String), &config); err != nil {
		return nil, fmt.Errorf("error unmarshalling config history entry: %w", err)
	}
	return &config, nil
}

var ErrNoConfigDraft = errors.New("no staged config draft")

// GetConfigDraft returns the staged config draft, ErrNoConfigDraft if none
func (m *Metadata) GetConfigDraft(ctx context.Context) (*types.ConfigDraft, error) {
	var draftStr sql.NullString
	row := m.db.QueryRowContext(ctx, `select draft from config_draft where id = 1`)
	if err := row.Scan(&draftStr); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrNoConfigDraft
		}
		return nil, fmt.Errorf("error querying config draft: %w", err)
	}

	var draft types.ConfigDraft
	if err := json.Unmarshal([]byte(draftStr.String), &draft); err != nil {
		return nil, fmt.Errorf("error unmarshalling config draft: %w", err)
	}
	return &draft, nil
}

// SetConfigDraft creates or replaces the staged config draft
func (m *Metadata) SetConfigDraft(ctx context.Context, draft *types.ConfigDraft) error {
	draftJson, err := json.Marshal(draft)
	if err != nil {
		return fmt.Errorf("error marshalling config draft: %w", err)
	}
	_, err = m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into config_draft (id, draft) values (1, ?) on conflict(id) do update set draft = excluded.draft`),
		string(draftJson))
	if err != nil {
		return fmt.Errorf("error saving config draft: %w", err)
	}
	return nil
}

// DeleteConfigDraft drops the staged config draft
func (m *Metadata) DeleteConfigDraft(ctx context.Context) error {
	if _, err := m.db.ExecContext(ctx, `delete from config_draft where id = 1`); err != nil {
		return fmt.Errorf("error deleting config draft: %w", err)
	}
	return nil
}

func (m *Metadata) GetConfig() (*types.DynamicConfig, error) {
	return m.GetConfigContext(context.Background())
}

// GetConfigContext is GetConfig with a context which bounds the read: a
// query blocked on a lock or waiting for a connection returns once ctx is done
func (m *Metadata) GetConfigContext(ctx context.Context) (*types.DynamicConfig, error) {
	var configStr sql.NullString
	row := m.db.QueryRowContext(ctx, system.RebindQuery(m.dbType, `select config from config`))
	err := row.Scan(&configStr)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrConfigNotFound
		}
		return nil, fmt.Errorf("error querying config: %w", err)
	}

	var config types.DynamicConfig
	if configStr.Valid && configStr.String != "" {
		err = json.Unmarshal([]byte(configStr.String), &config)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling config: %w", err)
		}
	}

	return &config, nil
}

// tableExists reports whether a table exists, for idempotent additive
// migrations. It queries through q (the upgrade transaction, so tables the
// transaction created are seen; catalog reads never abort a PostgreSQL
// transaction). On PostgreSQL the name is resolved through the search_path
// (to_regclass), exactly as the unqualified table name in the server's own
// statements resolves: the table the server would use counts, a same-named
// table in a schema outside the search_path does not
func (m *Metadata) tableExists(ctx context.Context, q dbQuerier, table string) (bool, error) {
	var query string
	if m.dbType == system.DB_TYPE_POSTGRES {
		query = `select count(*) from pg_class where oid = to_regclass($1) and relkind in ('r', 'p')`
	} else {
		query = `select count(*) from sqlite_master where type = 'table' and name = ?`
	}
	var count int
	if err := q.QueryRowContext(ctx, query, table).Scan(&count); err != nil {
		return false, fmt.Errorf("error checking table %s: %w", table, err)
	}
	return count > 0, nil
}

// columnExists reports whether a table has a column, see tableExists
func (m *Metadata) columnExists(ctx context.Context, q dbQuerier, table, column string) (bool, error) {
	var query string
	if m.dbType == system.DB_TYPE_POSTGRES {
		query = `select count(*) from pg_attribute where attrelid = to_regclass($1) and attname = $2 and attnum > 0 and not attisdropped`
	} else {
		query = `select count(*) from pragma_table_info(?) where name = ?`
	}
	var count int
	if err := q.QueryRowContext(ctx, query, table, column).Scan(&count); err != nil {
		return false, fmt.Errorf("error checking column %s.%s: %w", table, column, err)
	}
	return count > 0, nil
}

func (m *Metadata) FetchKV(ctx context.Context, key string) (map[string]any, error) {
	value, err := m.FetchKVBlob(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("error fetching value: %w", err)
	}
	var valueMap map[string]any
	err = json.Unmarshal([]byte(value), &valueMap)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling value: %w", err)
	}
	return valueMap, nil
}

func (m *Metadata) FetchKVBlob(ctx context.Context, key string) ([]byte, error) {
	row := m.db.QueryRowContext(ctx, system.RebindQuery(m.dbType, `select value from keystore where key = ? and (delete_at is null or delete_at > `+system.FuncNow(m.dbType)+`)`), key)
	var value []byte
	err := row.Scan(&value)
	if err != nil {
		return nil, fmt.Errorf("error querying keystore: %w", err)
	}
	return value, nil
}

func (m *Metadata) StoreKV(ctx context.Context, key string, value map[string]any, expireAt *time.Time) error {
	valueJson, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("error marshalling value: %w", err)
	}
	return m.StoreKVBlob(ctx, key, valueJson, expireAt)
}

func (m *Metadata) StoreKVBlob(ctx context.Context, key string, value []byte, expireAt *time.Time) error {
	_, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into keystore (key, value, create_time, delete_at) values (?, ?, `+system.FuncNow(m.dbType)+`, ?)`), key, value, toNullTime(expireAt))
	if err != nil {
		return fmt.Errorf("error storing value: %w", err)
	}
	return nil
}

func (m *Metadata) UpsertKVBlob(ctx context.Context, key string, value []byte, expireAt *time.Time) error {
	_, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`insert into keystore(key, value, create_time, delete_at) values (?, ?, `+system.FuncNow(m.dbType)+`, ?)
		 on conflict(key) do update set value = excluded.value, delete_at = excluded.delete_at`),
		key, value, toNullTime(expireAt))
	if err != nil {
		return fmt.Errorf("error upserting value: %w", err)
	}
	return nil
}

func (m *Metadata) UpdateKV(ctx context.Context, key string, value map[string]any) error {
	valueJson, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("error marshalling value: %w", err)
	}
	return m.UpdateKVBlob(ctx, key, valueJson)
}

func (m *Metadata) UpdateKVBlob(ctx context.Context, key string, value []byte) error {
	result, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`update keystore set value = ? where key = ?`), value, key)
	if err != nil {
		return fmt.Errorf("error updating value: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no key entry found with key for update: %s", key)
	}
	return nil
}

func (m *Metadata) DeleteKV(ctx context.Context, key string) error {
	_, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from keystore where key = ?`), key)
	if err != nil {
		return fmt.Errorf("error deleting value: %w", err)
	}
	return nil
}

// DeleteKVIfPresent deletes the entry and reports whether a row was actually
// removed. Used as an atomic single-consumer gate: with two concurrent deletes
// of the same key (e.g. a double-submitted single-use login state), exactly one
// caller sees deleted=true
func (m *Metadata) DeleteKVIfPresent(ctx context.Context, key string) (bool, error) {
	res, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType, `delete from keystore where key = ?`), key)
	if err != nil {
		return false, fmt.Errorf("error deleting value: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("error checking delete result: %w", err)
	}
	return n > 0, nil
}

func (m *Metadata) CleanupExpiredKV(ctx context.Context) error {
	_, err := m.db.ExecContext(ctx, `delete from keystore where delete_at is not null and delete_at <= `+system.FuncNow(m.dbType))
	if err != nil {
		return fmt.Errorf("error cleaning up expired kv entries: %w", err)
	}
	return nil
}

func (m *Metadata) CleanupAppVersions(ctx context.Context, app types.AppInfo) error {
	m.Logger.Trace().Msgf("cleaning up app versions for app %s retain %d", app.AppPathDomain, app.RetainVersions)
	if app.RetainVersions < 0 {
		return nil
	}

	// The current version may not be the latest (e.g. after a rollback), so only
	// consider versions <= the current one. Keep the current version plus
	// RetainVersions older versions below it; delete everything older.
	// OFFSET RetainVersions in a DESC-sorted list of versions <= current gives the
	// oldest version to keep. If fewer versions exist, the subquery returns NULL
	// and nothing is deleted.
	cutoffQuery := `SELECT version FROM app_versions WHERE appid = ? AND version <= ? ORDER BY version DESC LIMIT 1 OFFSET ?`

	_, err := m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`DELETE FROM app_versions WHERE appid = ? AND version < (`+cutoffQuery+`)`),
		app.Id, app.Id, app.Version, app.RetainVersions)
	if err != nil {
		return fmt.Errorf("error cleaning up app versions: %w", err)
	}

	_, err = m.db.ExecContext(ctx, system.RebindQuery(m.dbType,
		`DELETE FROM app_files WHERE appid = ? AND version < (`+cutoffQuery+`)`),
		app.Id, app.Id, app.Version, app.RetainVersions)
	if err != nil {
		return fmt.Errorf("error cleaning up app files: %w", err)
	}

	return nil
}

// GetAppVersionImageNames returns the generated image recorded on each
// stored version of the app (VersionMetadata.ImageName), keyed by version.
// Every stored version is a key; the value is empty for versions deployed
// before the image name was recorded and for image spec apps
func (m *Metadata) GetAppVersionImageNames(ctx context.Context, appId types.AppId) (map[int]string, error) {
	rows, err := m.db.QueryContext(ctx, system.RebindQuery(m.dbType,
		`select version, metadata from app_versions where appid = ?`), appId)
	if err != nil {
		return nil, fmt.Errorf("error querying app versions: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	images := map[int]string{}
	for rows.Next() {
		var version int
		var metadataStr sql.NullString
		if err := rows.Scan(&version, &metadataStr); err != nil {
			return nil, fmt.Errorf("error scanning app version: %w", err)
		}
		images[version] = ""
		if !metadataStr.Valid || metadataStr.String == "" {
			continue
		}
		var metadata types.AppMetadata
		if err := json.Unmarshal([]byte(metadataStr.String), &metadata); err != nil {
			return nil, fmt.Errorf("error unmarshalling version %d metadata: %w", version, err)
		}
		images[version] = metadata.VersionMetadata.ImageName
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating app versions: %w", err)
	}
	return images, nil
}

// RecordVersionImageName stores the generated image the app's current
// version was deployed with (VersionMetadata.ImageName) on the apps row and,
// for stage and prod apps, the app_versions row of that version, changing
// nothing else. Called by the server after a lazy container start (first
// request after a create, a version switch or a server restart), which has
// no metadata write of its own. The rows are read and written in one
// transaction; the update is skipped when the app moved to another version
// in between. The read locks the rows on PostgreSQL (its read committed
// transactions would otherwise let a reload commit between the read and
// the write, and the write replace the new version's metadata with the
// old); SQLite serializes writers, and a write after a concurrent commit
// fails (busy snapshot) rather than overwriting, see the metadata tests
func (m *Metadata) RecordVersionImageName(ctx context.Context, app *types.AppEntry, imageName string) error {
	tx, err := m.BeginTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	version := app.Metadata.VersionMetadata.Version
	rowLock := ""
	if m.dbType == system.DB_TYPE_POSTGRES {
		rowLock = " for update"
	}

	setImage := func(query string, update string, args ...any) error {
		var metadataStr sql.NullString
		if err := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType, query+rowLock), args...).Scan(&metadataStr); err != nil {
			return err
		}
		if !metadataStr.Valid || metadataStr.String == "" {
			return nil
		}
		var metadata types.AppMetadata
		if err := json.Unmarshal([]byte(metadataStr.String), &metadata); err != nil {
			return fmt.Errorf("error unmarshalling metadata: %w", err)
		}
		if metadata.VersionMetadata.Version != version || metadata.VersionMetadata.ImageName == imageName {
			return nil
		}
		metadata.VersionMetadata.ImageName = imageName
		metadataJson, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("error marshalling metadata: %w", err)
		}
		_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType, update), append([]any{string(metadataJson)}, args...)...)
		return err
	}

	if err := setImage(`select metadata from apps where path = ? and domain = ?`,
		`update apps set metadata = ? where path = ? and domain = ?`, app.Path, app.Domain); err != nil {
		return fmt.Errorf("error recording app image: %w", err)
	}
	if strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_PROD) || strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_STAGE) {
		if err := setImage(`select metadata from app_versions where appid = ? and version = ?`,
			`update app_versions set metadata = ? where appid = ? and version = ?`, app.Id, version); err != nil {
			return fmt.Errorf("error recording version image: %w", err)
		}
	}
	return m.CommitTransaction(tx)
}

func (m *Metadata) CleanupFiles(ctx context.Context) error {
	result, err := m.db.ExecContext(ctx, `DELETE FROM files WHERE sha NOT IN (SELECT DISTINCT sha FROM app_files)`)
	if err != nil {
		return fmt.Errorf("error cleaning up files: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return nil
	}

	if m.dbType == system.DB_TYPE_SQLITE {
		_, err = m.db.ExecContext(ctx, `VACUUM`)
		if err != nil {
			return fmt.Errorf("error vacuuming files: %w", err)
		}
	}
	return nil
}

func (m *Metadata) createServiceBindings(ctx context.Context, tx types.Transaction) error {
	_, err := tx.ExecContext(ctx, `create table services (id text not null, name text, service_type text, is_default bool, staging text not null default '', config json, create_time `+
		system.MapDataType(m.dbType, "datetime")+", update_time "+system.MapDataType(m.dbType, "datetime")+", PRIMARY KEY(name, service_type), UNIQUE(id))")
	if err != nil {
		return fmt.Errorf("error creating services table: %w", err)
	}

	_, err = tx.ExecContext(ctx,
		`CREATE UNIQUE INDEX services_one_default_per_type ON services(service_type) WHERE is_default`)
	if err != nil {
		return fmt.Errorf("error creating services default index: %w", err)
	}

	_, err = tx.ExecContext(ctx, `create table bindings (id text not null, path text, source text, service_type text not null default '', `+
		`service_name text not null default '', base_binding text not null default '', metadata json, staged_metadata json, `+
		`create_time `+system.MapDataType(m.dbType, "datetime")+", update_time "+system.MapDataType(m.dbType, "datetime")+", PRIMARY KEY(path), UNIQUE(id))")
	if err != nil {
		return fmt.Errorf("error creating bindings table: %w", err)
	}

	return nil
}

func (m *Metadata) CreateService(ctx context.Context, tx types.Transaction, service *types.Service) error {
	configJson, err := json.Marshal(service.Config)
	if err != nil {
		return fmt.Errorf("error marshalling service config: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`INSERT into services(id, name, service_type, is_default, staging, config, created_by, create_time, update_time) values(?, ?, ?, ?, ?, ?, ?, `+system.FuncNow(m.dbType)+`, `+system.FuncNow(m.dbType)+`)`),
		service.Id, service.Name, service.ServiceType, service.IsDefault, service.Staging, string(configJson), service.CreatedBy)
	if err != nil {
		return fmt.Errorf("error inserting service: %w", err)
	}
	return nil
}

func (m *Metadata) UpdateService(ctx context.Context, tx types.Transaction, service *types.Service) error {
	configJson, err := json.Marshal(service.Config)
	if err != nil {
		return fmt.Errorf("error marshalling service config: %w", err)
	}

	result, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`UPDATE services set is_default = ?, staging = ?, config = ?, update_time = `+system.FuncNow(m.dbType)+` where name = ? and service_type = ?`),
		service.IsDefault, service.Staging, string(configJson), service.Name, service.ServiceType)
	if err != nil {
		return fmt.Errorf("error updating service: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no service found with name %s and service_type %s", service.Name, service.ServiceType)
	}
	return nil
}

func (m *Metadata) ServiceExists(ctx context.Context, tx types.Transaction, serviceType, name string) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType,
		`select count(*) from services where service_type = ? and name = ?`), serviceType, name).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("error checking service: %w", err)
	}
	return count > 0, nil
}

// ClearServiceDefault unsets the is_default flag for any service of the given
// service_type except for the service with the given name. If exceptName is empty,
// the default flag is cleared for all services of that type.
func (m *Metadata) ClearServiceDefault(ctx context.Context, tx types.Transaction, serviceType, exceptName string) error {
	query := `UPDATE services set is_default = ?, update_time = ` + system.FuncNow(m.dbType) + ` where service_type = ? and is_default`
	args := []any{false, serviceType}
	if exceptName != "" {
		query += ` and name <> ?`
		args = append(args, exceptName)
	}
	_, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType, query), args...)
	if err != nil {
		return fmt.Errorf("error clearing default service: %w", err)
	}
	return nil
}

func (m *Metadata) ClearServiceStaging(ctx context.Context, tx types.Transaction, serviceType, staging string) error {
	_, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`UPDATE services set staging = ?, update_time = `+system.FuncNow(m.dbType)+` where service_type = ? and staging = ?`),
		"", serviceType, staging)
	if err != nil {
		return fmt.Errorf("error clearing staging service: %w", err)
	}
	return nil
}

// CountServices returns the number of services of the given service_type.
func (m *Metadata) CountServices(ctx context.Context, tx types.Transaction, serviceType string) (int, error) {
	var count int
	err := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType,
		`select count(*) from services where service_type = ?`), serviceType).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("error counting services: %w", err)
	}
	return count, nil
}

func (m *Metadata) DeleteService(ctx context.Context, tx types.Transaction, name, serviceType string) error {
	result, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`delete from services where name = ? and service_type = ?`), name, serviceType)
	if err != nil {
		return fmt.Errorf("error deleting service: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no service found with name %s and service_type %s", name, serviceType)
	}
	return nil
}

func (m *Metadata) GetDefaultService(ctx context.Context, tx types.Transaction, serviceType string) (*types.Service, error) {
	row := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType,
		`select id, name, service_type, is_default, staging, config, created_by, create_time, update_time from services where service_type = ? and is_default`), serviceType)
	var service types.Service
	var configStr sql.NullString
	err := row.Scan(&service.Id, &service.Name, &service.ServiceType, &service.IsDefault, &service.Staging, &configStr, &service.CreatedBy, &service.CreateTime, &service.UpdateTime)
	if err != nil {
		return nil, fmt.Errorf("error querying default service: %w", err)
	}
	if configStr.Valid && configStr.String != "" {
		err = json.Unmarshal([]byte(configStr.String), &service.Config)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling service config: %w", err)
		}
	}
	return &service, nil
}

func (m *Metadata) GetService(ctx context.Context, tx types.Transaction, serviceType, name string) (*types.Service, error) {
	row := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType,
		`select id, name, service_type, is_default, staging, config, created_by, create_time, update_time from services where service_type = ? and name = ?`), serviceType, name)
	var service types.Service
	var configStr sql.NullString
	err := row.Scan(&service.Id, &service.Name, &service.ServiceType, &service.IsDefault, &service.Staging, &configStr, &service.CreatedBy, &service.CreateTime, &service.UpdateTime)
	if err != nil {
		return nil, fmt.Errorf("error querying service: %w", err)
	}

	if configStr.Valid && configStr.String != "" {
		err = json.Unmarshal([]byte(configStr.String), &service.Config)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling service config: %w", err)
		}
	}
	return &service, nil
}

// ListServices returns services filtered by the optional serviceType and name. Empty string means no filter.
func (m *Metadata) ListServices(ctx context.Context, tx types.Transaction, serviceType, name string) ([]*types.Service, error) {
	query := `select id, name, service_type, is_default, staging, config, created_by, create_time, update_time from services`
	args := make([]any, 0, 2)
	conds := make([]string, 0, 2)
	if serviceType != "" {
		conds = append(conds, `service_type = ?`)
		args = append(args, serviceType)
	}
	if name != "" {
		conds = append(conds, `name = ?`)
		args = append(args, name)
	}
	if len(conds) > 0 {
		query += ` where ` + strings.Join(conds, ` and `)
	}
	query += ` order by service_type, name`

	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, query))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query(args...)
	if err != nil {
		return nil, fmt.Errorf("error querying services: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	services := make([]*types.Service, 0)
	for rows.Next() {
		var service types.Service
		var configStr sql.NullString
		err = rows.Scan(&service.Id, &service.Name, &service.ServiceType, &service.IsDefault, &service.Staging, &configStr, &service.CreatedBy, &service.CreateTime, &service.UpdateTime)
		if err != nil {
			return nil, fmt.Errorf("error scanning service: %w", err)
		}
		if configStr.Valid && configStr.String != "" {
			err = json.Unmarshal([]byte(configStr.String), &service.Config)
			if err != nil {
				return nil, fmt.Errorf("error unmarshalling service config: %w", err)
			}
		}
		services = append(services, &service)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}
	return services, nil
}

func (m *Metadata) CreateBinding(ctx context.Context, tx types.Transaction, binding *types.Binding) error {
	metadataJson, err := json.Marshal(binding.Metadata)
	if err != nil {
		return fmt.Errorf("error marshalling binding metadata: %w", err)
	}
	stagedMetadataJson, err := json.Marshal(binding.StagedMetadata)
	if err != nil {
		return fmt.Errorf("error marshalling staged binding metadata: %w", err)
	}

	_, err = tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`INSERT into bindings(id, path, source, service_type, service_name, base_binding, metadata, staged_metadata, created_by, created_by_sync_id, create_time, update_time) values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, `+system.FuncNow(m.dbType)+`, `+system.FuncNow(m.dbType)+`)`),
		binding.Id, binding.Path, binding.Source, binding.ServiceType, binding.ServiceName, binding.DerivedFrom, string(metadataJson), string(stagedMetadataJson), binding.CreatedBy, binding.CreatedBySyncId)
	if err != nil {
		return fmt.Errorf("error inserting binding: %w", err)
	}
	return nil
}

func (m *Metadata) UpdateBinding(ctx context.Context, tx types.Transaction, binding *types.Binding) error {
	metadataJson, err := json.Marshal(binding.Metadata)
	if err != nil {
		return fmt.Errorf("error marshalling binding metadata: %w", err)
	}
	stagedMetadataJson, err := json.Marshal(binding.StagedMetadata)
	if err != nil {
		return fmt.Errorf("error marshalling staged binding metadata: %w", err)
	}

	result, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`UPDATE bindings set source = ?, service_type = ?, service_name = ?, base_binding = ?, metadata = ?, staged_metadata = ?, update_time = `+system.FuncNow(m.dbType)+` where path = ?`),
		binding.Source, binding.ServiceType, binding.ServiceName, binding.DerivedFrom, string(metadataJson), string(stagedMetadataJson), binding.Path)
	if err != nil {
		return fmt.Errorf("error updating binding: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no binding found with path %s", binding.Path)
	}
	return nil
}

func (m *Metadata) DeleteBinding(ctx context.Context, tx types.Transaction, path string) error {
	result, err := tx.ExecContext(ctx, system.RebindQuery(m.dbType,
		`delete from bindings where path = ?`), path)
	if err != nil {
		return fmt.Errorf("error deleting binding: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error getting rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("no binding found with path %s", path)
	}
	return nil
}

func (m *Metadata) GetBinding(ctx context.Context, tx types.Transaction, path string) (*types.Binding, error) {
	row := tx.QueryRowContext(ctx, system.RebindQuery(m.dbType,
		`select id, path, source, service_type, service_name, base_binding, metadata, staged_metadata, created_by, created_by_sync_id, create_time, update_time from bindings where path = ?`), path)

	var binding types.Binding
	var metadataStr, stagedMetadataStr sql.NullString
	err := row.Scan(&binding.Id, &binding.Path, &binding.Source, &binding.ServiceType, &binding.ServiceName, &binding.DerivedFrom, &metadataStr, &stagedMetadataStr, &binding.CreatedBy, &binding.CreatedBySyncId, &binding.CreateTime, &binding.UpdateTime)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("binding not found with path: %s", path)
		}
		return nil, fmt.Errorf("error querying binding: %w", err)
	}

	if metadataStr.Valid && metadataStr.String != "" {
		if err = json.Unmarshal([]byte(metadataStr.String), &binding.Metadata); err != nil {
			return nil, fmt.Errorf("error unmarshalling binding metadata: %w", err)
		}
	}
	if stagedMetadataStr.Valid && stagedMetadataStr.String != "" {
		if err = json.Unmarshal([]byte(stagedMetadataStr.String), &binding.StagedMetadata); err != nil {
			return nil, fmt.Errorf("error unmarshalling staged binding metadata: %w", err)
		}
	}
	return &binding, nil
}

// GetServiceNamesUsingStaging returns the names of the services of the given
// type that use the named service as their staging service, ordered by name.
func (m *Metadata) GetServiceNamesUsingStaging(ctx context.Context, tx types.Transaction, serviceType, staging string) ([]string, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType,
		`select name from services where service_type = ? and staging = ? order by name`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query(serviceType, staging)
	if err != nil {
		return nil, fmt.Errorf("error querying staging service users: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	names := make([]string, 0)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("error scanning service name: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	return names, nil
}

// GetBindingPathsForService returns the paths of the bindings provisioned from
// the given service, ordered by path.
func (m *Metadata) GetBindingPathsForService(ctx context.Context, tx types.Transaction, serviceType, serviceName string) ([]string, error) {
	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType,
		`select path from bindings where service_type = ? and service_name = ? order by path`))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query(serviceType, serviceName)
	if err != nil {
		return nil, fmt.Errorf("error querying service bindings: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	paths := make([]string, 0)
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, fmt.Errorf("error scanning binding path: %w", err)
		}
		paths = append(paths, path)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	return paths, nil
}

// ListBindings returns bindings filtered by the optional source. Empty string means no filter.
func (m *Metadata) ListBindings(ctx context.Context, tx types.Transaction, source string) ([]*types.Binding, error) {
	query := `select id, path, source, service_type, service_name, base_binding, metadata, staged_metadata, created_by, created_by_sync_id, create_time, update_time from bindings`
	args := make([]any, 0, 1)
	if source != "" {
		query += ` where source = ?`
		args = append(args, source)
	}
	query += ` order by path`

	stmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, query))
	if err != nil {
		return nil, fmt.Errorf("error preparing statement: %w", err)
	}
	defer stmt.Close() //nolint:errcheck

	rows, err := stmt.Query(args...)
	if err != nil {
		return nil, fmt.Errorf("error querying bindings: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	bindings := make([]*types.Binding, 0)
	for rows.Next() {
		var binding types.Binding
		var metadataStr, stagedMetadataStr sql.NullString
		err = rows.Scan(&binding.Id, &binding.Path, &binding.Source, &binding.ServiceType, &binding.ServiceName, &binding.DerivedFrom, &metadataStr, &stagedMetadataStr, &binding.CreatedBy, &binding.CreatedBySyncId, &binding.CreateTime, &binding.UpdateTime)
		if err != nil {
			return nil, fmt.Errorf("error scanning binding: %w", err)
		}
		if metadataStr.Valid && metadataStr.String != "" {
			if err = json.Unmarshal([]byte(metadataStr.String), &binding.Metadata); err != nil {
				return nil, fmt.Errorf("error unmarshalling binding metadata: %w", err)
			}
		}
		if stagedMetadataStr.Valid && stagedMetadataStr.String != "" {
			if err = json.Unmarshal([]byte(stagedMetadataStr.String), &binding.StagedMetadata); err != nil {
				return nil, fmt.Errorf("error unmarshalling staged binding metadata: %w", err)
			}
		}
		bindings = append(bindings, &binding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return nil, fmt.Errorf("error closing rows: %w", closeErr)
	}
	return bindings, nil
}

func (m *Metadata) migrateLinkedAppPaths(ctx context.Context, tx types.Transaction) error {
	if _, err := tx.ExecContext(ctx, `alter table apps add column linked_app_path text`); err != nil {
		return fmt.Errorf("error migrating linked app paths: %w", err)
	}

	// Reconstruct the linked app path for existing apps from the legacy suffix based naming.
	// Rows that do not match the legacy convention are left null; the runtime falls back to
	// suffix trimming for those.
	linkedAppPaths, err := m.collectLinkedAppPaths(ctx, tx)
	if err != nil {
		return err
	}

	updateStmt, err := tx.PrepareContext(ctx, system.RebindQuery(m.dbType, `update apps set linked_app_path = ? where id = ?`))
	if err != nil {
		return fmt.Errorf("error preparing linked path update: %w", err)
	}
	defer updateStmt.Close() //nolint:errcheck

	for id, linkedAppPath := range linkedAppPaths {
		if _, err := updateStmt.ExecContext(ctx, linkedAppPath, id); err != nil {
			return fmt.Errorf("error updating linked app path for %s: %w", id, err)
		}
	}
	return nil
}

// collectLinkedAppPaths reads all apps and derives, for each linked app, the path of its
// counterpart using the legacy suffix based naming (prod<->stage, preview->base).
func (m *Metadata) collectLinkedAppPaths(ctx context.Context, tx types.Transaction) (map[types.AppId]string, error) {
	rows, err := tx.QueryContext(ctx, `select id, path, domain from apps`)
	if err != nil {
		return nil, fmt.Errorf("error querying apps for linked path migration: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	linkedAppPaths := make(map[types.AppId]string)
	for rows.Next() {
		var id types.AppId
		var path, domain string
		if err := rows.Scan(&id, &path, &domain); err != nil {
			return nil, fmt.Errorf("error scanning app for linked path migration: %w", err)
		}

		linked := types.AppPathDomain{Domain: domain}
		switch {
		case strings.HasPrefix(string(id), types.ID_PREFIX_APP_PROD):
			if path == "" {
				path = "/"
			}
			linked.Path = path + types.STAGE_SUFFIX
		case strings.HasPrefix(string(id), types.ID_PREFIX_APP_STAGE) && strings.HasSuffix(path, types.STAGE_SUFFIX):
			linked.Path = strings.TrimSuffix(path, types.STAGE_SUFFIX)
		case strings.HasPrefix(string(id), types.ID_PREFIX_APP_PREVIEW):
			if previewIndex := strings.Index(path, types.PREVIEW_SUFFIX); previewIndex >= 0 {
				linked.Path = path[:previewIndex]
			}
		}
		if linked.Path != "" {
			linkedAppPaths[id] = linked.String()
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating apps for linked path migration: %w", err)
	}
	return linkedAppPaths, nil
}

func toNullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{Valid: false}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

// BeginTransaction starts a new Transaction
func (m *Metadata) BeginTransaction(ctx context.Context) (types.Transaction, error) {
	tx, err := m.db.BeginTx(ctx, nil)
	return types.Transaction{Tx: tx}, err
}

// CommitTransaction commits a transaction
func (m *Metadata) CommitTransaction(tx types.Transaction) error {
	return tx.Commit()
}

// RollbackTransaction rolls back a transaction
func (m *Metadata) RollbackTransaction(tx types.Transaction) error {
	return tx.Rollback()
}
