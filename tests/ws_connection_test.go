package tests

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestServerUpAndRunning(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)
}

func TestWebSocketRegisterHandshake(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appName := uniqueAppName("ws-handshake")
	_, resp := dialRegisterWS(t, cfg, appName, nil)

	if resp == nil {
		t.Fatalf("expected non-nil HTTP upgrade response")
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected HTTP 101 Switching Protocols, got %d", resp.StatusCode)
	}
}

func TestWebSocketRegisterWithValidAppID(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appName := uniqueAppName("ws-appid")
	headers := http.Header{"app_id": {"550e8400-e29b-41d4-a716-446655440000"}}

	conn, resp := dialRegisterWS(t, cfg, appName, headers)
	if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected HTTP 101 Switching Protocols with valid app_id UUID")
	}
	verifyPingPong(t, conn, "gara-appid-ping", 3*time.Second)
}

func TestWebSocketPingPongKeepAlive(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appName := uniqueAppName("ws-ping")
	conn, _ := dialRegisterWS(t, cfg, appName, nil)

	verifyPingPong(t, conn, "gara-keepalive-ping", 3*time.Second)
}

func TestWebSocketProtocolFramesAccepted(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appName := uniqueAppName("ws-frames")
	conn, _ := dialRegisterWS(t, cfg, appName, nil)

	const syntheticReqID = "synthetic-test-req-001"

	// Send well-formed tunnel stream frames matching the gara server protocol.
	// Because the request ID is synthetic, the server should safely ignore them
	// and keep the WebSocket connection open.
	startFrame := map[string]any{
		"type":    "http_response_start",
		"id":      syntheticReqID,
		"status":  http.StatusOK,
		"headers": map[string][]string{"Content-Type": {"application/json"}},
	}
	if err := conn.WriteJSON(startFrame); err != nil {
		t.Fatalf("write http_response_start frame: %v", err)
	}

	chunkFrame := map[string]any{
		"type":     "http_response_chunk",
		"id":       syntheticReqID,
		"has_body": true,
	}
	if err := conn.WriteJSON(chunkFrame); err != nil {
		t.Fatalf("write http_response_chunk frame: %v", err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("write binary chunk payload: %v", err)
	}

	endFrame := map[string]any{
		"type": "http_response_end",
		"id":   syntheticReqID,
	}
	if err := conn.WriteJSON(endFrame); err != nil {
		t.Fatalf("write http_response_end frame: %v", err)
	}

	// Confirm the server kept the tunnel connection healthy after processing frames.
	verifyPingPong(t, conn, "after-protocol-frames", 3*time.Second)
}

func TestWebSocketMultipleWorkersSameApp(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	const workerCount = 3
	appName := uniqueAppName("ws-multi-worker")

	conns := make([]*websocket.Conn, workerCount)
	for i := range workerCount {
		conn, resp := dialRegisterWS(t, cfg, appName, nil)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("worker %d: expected HTTP 101, got %d", i, resp.StatusCode)
		}
		conns[i] = conn
	}

	// Verify all registered workers for the same app are concurrently alive.
	errCh := make(chan error, workerCount)
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Add(1)
		go func(idx int, c *websocket.Conn) {
			defer wg.Done()
			if err := checkPingPong(c, "worker-ping-"+string(rune('a'+idx)), 3*time.Second); err != nil {
				errCh <- err
			}
		}(i, conn)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent worker ping failed: %v", err)
	}
}

func TestWebSocketMultipleDistinctApps(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appNames := []string{
		uniqueAppName("billing"),
		uniqueAppName("search"),
		uniqueAppName("app_underscore"),
	}

	conns := make([]*websocket.Conn, len(appNames))
	for i, name := range appNames {
		conn, resp := dialRegisterWS(t, cfg, name, nil)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("app %q: expected HTTP 101, got %d", name, resp.StatusCode)
		}
		conns[i] = conn
	}

	for i, conn := range conns {
		verifyPingPong(t, conn, "ping-"+appNames[i], 3*time.Second)
	}
}

func TestWebSocketReconnectSameApp(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	appName := uniqueAppName("ws-reconnect")

	// First connection.
	conn1, resp1 := dialRegisterWS(t, cfg, appName, nil)
	if resp1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("initial connect: expected HTTP 101, got %d", resp1.StatusCode)
	}
	verifyPingPong(t, conn1, "first-conn", 3*time.Second)
	closeWSGracefully(conn1)

	// Allow server unregister handler a brief moment to clean up.
	time.Sleep(100 * time.Millisecond)

	// Second connection using the exact same application name.
	conn2, resp2 := dialRegisterWS(t, cfg, appName, nil)
	if resp2.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("reconnect: expected HTTP 101, got %d", resp2.StatusCode)
	}
	verifyPingPong(t, conn2, "second-conn", 3*time.Second)
}

func TestWebSocketEndpointValidation(t *testing.T) {
	cfg := loadTestConfig(t)
	requireServerRunning(t, cfg)

	httpClient := cfg.httpClient()

	t.Run("non_websocket_http_get_rejected", func(t *testing.T) {
		appName := uniqueAppName("http-only")
		endpoint := cfg.httpURL(cfg.registerPath + "/" + appName)

		resp, err := httpClient.Get(endpoint)
		if err != nil {
			t.Fatalf("HTTP GET %s failed (is gara server running?): %v", endpoint, err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 Bad Request for non-WebSocket GET to %s, got %d", endpoint, resp.StatusCode)
		}
	})

	t.Run("disallowed_http_method_post_rejected", func(t *testing.T) {
		appName := uniqueAppName("post-only")
		endpoint := cfg.httpURL(cfg.registerPath + "/" + appName)

		resp, err := httpClient.Post(endpoint, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("HTTP POST %s failed (is gara server running?): %v", endpoint, err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected HTTP 405 Method Not Allowed for POST to %s, got %d", endpoint, resp.StatusCode)
		}
	})

	t.Run("missing_application_name_rejected", func(t *testing.T) {
		target := cfg.registerURL("")
		ctx, cancel := context.WithTimeout(context.Background(), cfg.dialTimeout)
		defer cancel()

		conn, resp, err := cfg.dialer().DialContext(ctx, target, nil)
		if err == nil {
			closeWSGracefully(conn)
			t.Fatalf("expected WebSocket dial to %s (empty application_name) to be rejected, but upgrade succeeded", target)
		}
		if resp == nil {
			t.Fatalf("expected HTTP error response from running gara server at %s, got connection error: %v", target, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected HTTP 404 or 400 for empty application_name at %s, got %d", target, resp.StatusCode)
		}
	})

	t.Run("unknown_ws_path_rejected", func(t *testing.T) {
		target := cfg.rawWSURL("/__unknown_endpoint")
		ctx, cancel := context.WithTimeout(context.Background(), cfg.dialTimeout)
		defer cancel()

		conn, resp, err := cfg.dialer().DialContext(ctx, target, nil)
		if err == nil {
			closeWSGracefully(conn)
			t.Fatalf("expected WebSocket dial to %s to be rejected, but upgrade succeeded", target)
		}
		if resp == nil {
			t.Fatalf("expected HTTP 404 response from running gara server at %s, got connection error: %v", target, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected HTTP 404 Not Found for %s, got %d", target, resp.StatusCode)
		}
	})

	t.Run("invalid_app_id_header_rejected", func(t *testing.T) {
		appName := uniqueAppName("bad-appid")
		target := cfg.registerURL(appName)
		ctx, cancel := context.WithTimeout(context.Background(), cfg.dialTimeout)
		defer cancel()

		headers := http.Header{"app_id": {"not-a-valid-uuid"}}
		conn, resp, err := cfg.dialer().DialContext(ctx, target, headers)
		if err == nil {
			closeWSGracefully(conn)
			t.Fatalf("expected WebSocket dial to %s with invalid app_id to be rejected, but upgrade succeeded", target)
		}
		if resp == nil {
			t.Fatalf("expected HTTP 400 response from running gara server at %s, got connection error: %v", target, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 Bad Request for invalid app_id header at %s, got %d", target, resp.StatusCode)
		}
	})
}
