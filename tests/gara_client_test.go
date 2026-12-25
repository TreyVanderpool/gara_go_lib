package tests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/TreyVanderpool/gara_go_lib"
)

func noopTestHandler(_ context.Context, req *gara.IncomingRequest, w *gara.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"app":    req.AppName,
		"method": req.Method,
		"path":   req.Path,
	})
}

func waitForLogSubstring(t *testing.T, buf *logBuffer, substr string, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if buf.Contains(substr) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for log %q; captured logs:\n%s", timeout, substr, buf.String())
}

func TestGaraClientConnectsAndShutsDown(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	logs := captureStdLog(t)
	appName := uniqueAppName("client-basic")

	client, err := gara.New(gara.Config{
		ServerWSURL:     cfg.wsURL.String(),
		AppName:         appName,
		Handler:         noopTestHandler,
		TLSClientConfig: cfg.tlsConfig(),
		ReconnectBase:   100 * time.Millisecond,
		ReconnectMax:    500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("gara.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Run(ctx)
	}()

	expectedStarted := fmt.Sprintf("tunnelclient[%s]: started at ", appName)
	waitForLogSubstring(t, logs, expectedStarted, 5*time.Second)

	// Ensure the connection remains stable and does not immediately drop.
	time.Sleep(250 * time.Millisecond)
	disconnectMarker := fmt.Sprintf("tunnelclient[%s]: disconnected", appName)
	if logs.Contains(disconnectMarker) {
		t.Fatalf("gara.Client disconnected unexpectedly while running; logs:\n%s", logs.String())
	}

	// Cancel context and verify clean shutdown.
	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Fatalf("expected context.Canceled on shutdown, got: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for gara.Client.Run to exit after context cancellation")
	}
}

func TestGaraClientWithCustomHeaders(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	logs := captureStdLog(t)
	appName := uniqueAppName("client-headers")

	headers := http.Header{}
	headers.Set("X-Gara-Client", "gara-go-lib-test")
	headers.Set("X-Test-App", appName)

	client, err := gara.New(gara.Config{
		ServerWSURL:     cfg.wsURL.String(),
		AppName:         appName,
		Handler:         noopTestHandler,
		Headers:         headers,
		TLSClientConfig: cfg.tlsConfig(),
		ReconnectBase:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("gara.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Run(ctx)
	}()

	waitForLogSubstring(t, logs, fmt.Sprintf("tunnelclient[%s]: started at ", appName), 5*time.Second)

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Fatalf("unexpected error on shutdown: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for gara.Client shutdown")
	}
}

func TestGaraClientWithAppID(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	logs := captureStdLog(t)
	appName := uniqueAppName("client-appid")
	const appID = "550e8400-e29b-41d4-a716-446655440000"

	client, err := gara.New(gara.Config{
		ServerWSURL:     cfg.wsURL.String(),
		AppName:         appName,
		AppID:           appID,
		Handler:         noopTestHandler,
		TLSClientConfig: cfg.tlsConfig(),
		ReconnectBase:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("gara.New with valid AppID failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Run(ctx)
	}()

	waitForLogSubstring(t, logs, fmt.Sprintf("tunnelclient[%s]: started at ", appName), 5*time.Second)
	waitForLogSubstring(t, logs, fmt.Sprintf("app_id=%s", appID), 5*time.Second)

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Fatalf("unexpected error on shutdown: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for gara.Client shutdown")
	}
}

func TestGaraClientConcurrentInstances(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	logs := captureStdLog(t)

	appNames := []string{
		uniqueAppName("client-concurrent-a"),
		uniqueAppName("client-concurrent-b"),
		uniqueAppName("client-concurrent-c"),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errChs := make([]chan error, len(appNames))
	for i, name := range appNames {
		client, err := gara.New(gara.Config{
			ServerWSURL:     cfg.wsURL.String(),
			AppName:         name,
			Handler:         noopTestHandler,
			TLSClientConfig: cfg.tlsConfig(),
			ReconnectBase:   100 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("gara.New(%q) failed: %v", name, err)
		}
		errChs[i] = make(chan error, 1)
		go func(c *gara.Client, ch chan error) {
			ch <- c.Run(ctx)
		}(client, errChs[i])
	}

	for _, name := range appNames {
		waitForLogSubstring(t, logs, fmt.Sprintf("tunnelclient[%s]: started at ", name), 5*time.Second)
	}

	cancel()
	for i, ch := range errChs {
		select {
		case runErr := <-ch:
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				t.Fatalf("client %q exited with unexpected error: %v", appNames[i], runErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for client %q to shut down", appNames[i])
		}
	}
}

func TestGaraClientReconnectLifecycle(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appName := uniqueAppName("client-restart")

	runSession := func(attempt int) {
		logs := captureStdLog(t)

		client, err := gara.New(gara.Config{
			ServerWSURL:     cfg.wsURL.String(),
			AppName:         appName,
			Handler:         noopTestHandler,
			TLSClientConfig: cfg.tlsConfig(),
			ReconnectBase:   100 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("attempt %d: gara.New failed: %v", attempt, err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		errCh := make(chan error, 1)
		go func() {
			errCh <- client.Run(ctx)
		}()

		waitForLogSubstring(t, logs, fmt.Sprintf("tunnelclient[%s]: started at ", appName), 5*time.Second)

		cancel()
		select {
		case runErr := <-errCh:
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				t.Fatalf("attempt %d: unexpected shutdown error: %v", attempt, runErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("attempt %d: timed out waiting for shutdown", attempt)
		}
	}

	runSession(1)
	time.Sleep(100 * time.Millisecond)
	runSession(2)
}

func TestGaraClientStaysConnectedPastReadDeadline(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	logs := captureStdLog(t)
	appName := uniqueAppName("client-keepalive")

	const (
		readDeadline = 600 * time.Millisecond
		idleWait     = 1500 * time.Millisecond // 2.5x ReadDeadline
	)

	client, err := gara.New(gara.Config{
		ServerWSURL:     cfg.wsURL.String(),
		AppName:         appName,
		Handler:         noopTestHandler,
		TLSClientConfig: cfg.tlsConfig(),
		ReadDeadline:    readDeadline, // PingInterval auto-defaults to 200ms
		ReconnectBase:   100 * time.Millisecond,
		ReconnectMax:    500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("gara.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Run(ctx)
	}()

	expectedStarted := fmt.Sprintf("tunnelclient[%s]: started at ", appName)
	waitForLogSubstring(t, logs, expectedStarted, 5*time.Second)

	time.Sleep(idleWait)

	disconnectMarker := fmt.Sprintf("tunnelclient[%s]: disconnected", appName)
	if logs.Contains(disconnectMarker) {
		t.Fatalf("gara.Client disconnected during %s idle period (ReadDeadline=%s); logs:\n%s", idleWait, readDeadline, logs.String())
	}

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Fatalf("expected context.Canceled on shutdown, got: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for gara.Client.Run to exit after context cancellation")
	}
}
