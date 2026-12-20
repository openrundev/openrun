// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/openrundev/openrun/internal/app"
	app_test "github.com/openrundev/openrun/internal/app/tests"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

func TestListAppsRetirementWaitsForRequest(t *testing.T) {
	s := newBenchServer("")
	a, _, err := app_test.CreateTestApp(s.Logger, map[string]string{"app.star": `
app = ace.app("listing", routes=[ace.api("/")])
def handler(req):
    return {"ok": True}
`})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	s.listAppsApp = a
	// Hold the same request lease used by the listing route.
	s.listAppsMu.RLock()
	retired := make(chan struct{})
	go func() { s.closeListAppsApp(); close(retired) }()
	response := httptest.NewRecorder()
	a.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/test", nil))
	s.listAppsMu.RUnlock()
	if response.Code != http.StatusOK {
		t.Fatalf("in-flight listing failed: %d %s", response.Code, response.Body.String())
	}
	select {
	case <-retired:
	case <-time.After(5 * time.Second):
		t.Fatal("listing was not retired after request completion")
	}
	if s.listAppsApp != nil {
		t.Fatal("retired listing remained cached")
	}
	if _, err := a.Reload(context.Background(), true, true, types.DryRunFalse, app.ReloadOptions{}); err == nil {
		t.Fatal("retired listing was not closed")
	}
}

func TestShutdownClosesActiveRequestsOnTimeout(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		defer close(stopped)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		response, err := server.Client().Get(server.URL)
		if err == nil {
			_ = response.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := shutdownHTTPServer(ctx, server.Config); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown error = %v, want cancellation", err)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("active request was not canceled")
	}
	select {
	case <-clientDone:
	case <-time.After(5 * time.Second):
		t.Fatal("client connection was not closed")
	}
}

func TestStopAuditWriterCancelsAndJoinsCleanup(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck
	db.SetMaxOpenConns(1)
	held, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close() //nolint:errcheck
	server := newBenchServer("")
	server.staticConfig.System.HttpEventRetentionDays = 1
	server.auditDB, server.auditDbType = db, system.DB_TYPE_SQLITE
	server.auditEvents = make(chan *types.AuditEvent)
	server.auditStop, server.auditDone = make(chan struct{}), make(chan struct{})
	cleanupDone := make(chan struct{})
	var cleanupCtx context.Context
	server.auditCleanup = system.StartBackgroundTask(context.Background(), func(ctx context.Context) {
		defer close(cleanupDone)
		cleanupCtx = ctx
		server.auditCleanupPass(ctx)
	})
	go server.auditWriterLoop()
	defer func() {
		// Also unblock an implementation that accidentally drops ctx.
		_ = held.Close()
		server.stopAuditWriter()
	}()
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for db.Stats().WaitCount == 0 {
		select {
		case <-deadline:
			t.Fatal("cleanup did not wait for a connection")
		case <-ticker.C:
		}
	}
	stopped := make(chan struct{})
	go func() { server.stopAuditWriter(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("audit shutdown did not cancel pending SQL")
	}
	select {
	case <-cleanupDone:
	default:
		t.Fatal("audit shutdown returned before cleanup exited")
	}
	if cleanupCtx.Err() == nil {
		t.Fatal("audit cleanup context was not canceled")
	}
}

// A server draining a long request must not keep the listeners of the other
// servers open: after an in-place restart handoff those would keep accepting
// requests in the exiting process
func TestShutdownClosesAllListenersBeforeDraining(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	draining := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	}))
	defer draining.Close()
	// Deferred after draining.Close so it runs first: Close waits for the
	// handler, which a failed assertion would otherwise leave blocked
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer other.Close()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		if response, err := draining.Client().Get(draining.URL); err == nil {
			_ = response.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	shutdownDone := make(chan []error, 1) // buffered: the sender exits after a failed assertion
	go func() {
		shutdownDone <- shutdownHTTPServers(context.Background(), draining.Config, nil, other.Config)
	}()
	// The other listener closes while the first server still drains
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", other.Listener.Addr().String(), time.Second)
		if err != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener stayed open while another server drained")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-shutdownDone:
		t.Fatal("shutdown did not wait for the in-flight request")
	default:
	}
	releaseOnce()
	select {
	case errs := <-shutdownDone:
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish after the request completed")
	}
	<-clientDone
}
