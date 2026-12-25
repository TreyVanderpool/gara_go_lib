package gara

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestNewAppIDValidation(t *testing.T) {
	noop := func(context.Context, *IncomingRequest, *ResponseWriter) {}

	validCases := []struct {
		name    string
		appID   string
		headers http.Header
		wantID  string
	}{
		{
			name:   "omitted",
			appID:  "",
			wantID: "",
		},
		{
			name:   "lowercase_uuid",
			appID:  "550e8400-e29b-41d4-a716-446655440000",
			wantID: "550e8400-e29b-41d4-a716-446655440000",
		},
		{
			name:   "uppercase_uuid_with_whitespace",
			appID:  "  550E8400-E29B-41D4-A716-446655440000  ",
			wantID: "550E8400-E29B-41D4-A716-446655440000",
		},
		{
			name:    "uuid_via_headers",
			headers: http.Header{"app_id": {"123e4567-e89b-12d3-a456-426614174000"}},
			wantID:  "123e4567-e89b-12d3-a456-426614174000",
		},
		{
			name:    "config_app_id_overrides_header",
			appID:   "550e8400-e29b-41d4-a716-446655440000",
			headers: http.Header{"app_id": {"123e4567-e89b-12d3-a456-426614174000"}},
			wantID:  "550e8400-e29b-41d4-a716-446655440000",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Config{
				ServerWSURL: "ws://localhost:11806",
				AppName:     "billing",
				AppID:       tc.appID,
				Headers:     tc.headers,
				Handler:     noop,
			})
			if err != nil {
				t.Fatalf("expected valid config, got error: %v", err)
			}
			if c.cfg.AppID != tc.wantID {
				t.Fatalf("cfg.AppID = %q, want %q", c.cfg.AppID, tc.wantID)
			}

			hdrs := c.handshakeHeaders()
			gotHeader := getHeaderAppID(hdrs)
			if gotHeader != tc.wantID {
				t.Fatalf("handshake app_id header = %q, want %q", gotHeader, tc.wantID)
			}
		})
	}

	invalidCases := []struct {
		name    string
		appID   string
		headers http.Header
	}{
		{name: "too_short", appID: "550e8400-e29b-41d4-a716"},
		{name: "missing_hyphens", appID: "550e8400e29b41d4a716446655440000"},
		{name: "wrong_hyphen_positions", appID: "550e840-0e29b-41d4-a716-446655440000"},
		{name: "non_hex_character", appID: "550e8400-e29b-41d4-a716-44665544000z"},
		{name: "invalid_via_headers", headers: http.Header{"app_id": {"not-a-uuid"}}},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			_, err := New(Config{
				ServerWSURL: "ws://localhost:11806",
				AppName:     "billing",
				AppID:       tc.appID,
				Headers:     tc.headers,
				Handler:     noop,
			})
			if err == nil {
				t.Fatalf("expected error for invalid app_id (%s), got nil", tc.name)
			}
		})
	}
}

func TestIncomingRequestStartTime(t *testing.T) {
	now := time.Now().UTC()
	req := &IncomingRequest{StartTS: now.UnixNano()}
	if !req.StartTime().Equal(now) {
		t.Fatalf("StartTime() = %v, want %v", req.StartTime(), now)
	}

	zeroReq := &IncomingRequest{StartTS: 0}
	if !zeroReq.StartTime().IsZero() {
		t.Fatalf("expected zero time for StartTS=0, got %v", zeroReq.StartTime())
	}

	var nilReq *IncomingRequest
	if !nilReq.StartTime().IsZero() {
		t.Fatalf("expected zero time for nil IncomingRequest, got %v", nilReq.StartTime())
	}
}

func TestClientSendsAppIDHeaderAndReceivesStartTS(t *testing.T) {
	const wantAppID = "550e8400-e29b-41d4-a716-446655440000"
	wantStartTS := time.Now().Add(-150 * time.Millisecond).UnixNano()

	receivedHeaderCh := make(chan string, 1)
	handledReqCh := make(chan *IncomingRequest, 1)
	responseEndCh := make(chan tunnelStreamFrame, 1)

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
		gotAppID := r.Header.Get("app_id")
		if gotAppID == "" {
			if vals, ok := r.Header["app_id"]; ok && len(vals) > 0 {
				gotAppID = vals[0]
			}
		}
		receivedHeaderCh <- gotAppID

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		defer conn.Close()

		// Send a tunneled HTTP request with AppID and StartTS (UnixNano).
		meta := tunnelRequestMeta{
			Type:    "http_request",
			ID:      "req-startts-1",
			AppName: "billing",
			Method:  http.MethodGet,
			Path:    "/ping",
			Query:   "k=v",
			Headers: map[string][]string{"X-Trace": {"abc"}},
			HasBody: false,
			AppID:   wantAppID,
			StartTS: wantStartTS,
		}
		if err := conn.WriteJSON(meta); err != nil {
			t.Errorf("write request meta: %v", err)
			return
		}

		// Read until http_response_end.
		for {
			msgType, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if msgType == websocket.TextMessage {
				var frame tunnelStreamFrame
				if err := json.Unmarshal(payload, &frame); err == nil && frame.Type == "http_response_end" {
					responseEndCh <- frame
					return
				}
			}
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	client, err := New(Config{
		ServerWSURL:   wsURL,
		AppName:       "billing",
		AppID:         wantAppID,
		ReconnectBase: 50 * time.Millisecond,
		Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
			handledReqCh <- req
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- client.Run(ctx)
	}()

	select {
	case gotHeader := <-receivedHeaderCh:
		if gotHeader != wantAppID {
			t.Fatalf("server received app_id header %q, want %q", gotHeader, wantAppID)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for server handshake")
	}

	select {
	case req := <-handledReqCh:
		if req.AppID != wantAppID {
			t.Fatalf("req.AppID = %q, want %q", req.AppID, wantAppID)
		}
		if req.StartTS != wantStartTS {
			t.Fatalf("req.StartTS = %d, want %d", req.StartTS, wantStartTS)
		}
		if !req.StartTime().Equal(time.Unix(0, wantStartTS)) {
			t.Fatalf("req.StartTime() = %v, want %v", req.StartTime(), time.Unix(0, wantStartTS))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for handler invocation")
	}

	select {
	case endFrame := <-responseEndCh:
		if endFrame.ID != "req-startts-1" {
			t.Fatalf("endFrame.ID = %q, want %q", endFrame.ID, "req-startts-1")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for http_response_end")
	}

	cancel()
	select {
	case err := <-runErrCh:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected Run exit error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for client shutdown")
	}
}

func TestNewPingIntervalDefaultsAndValidation(t *testing.T) {
	noop := func(context.Context, *IncomingRequest, *ResponseWriter) {}

	validCases := []struct {
		name             string
		readDeadline     time.Duration
		pingInterval     time.Duration
		wantReadDeadline time.Duration
		wantPingInterval time.Duration
	}{
		{
			name:             "default_read_deadline",
			readDeadline:     0,
			pingInterval:     0,
			wantReadDeadline: 90 * time.Second,
			wantPingInterval: 30 * time.Second,
		},
		{
			name:             "large_custom_read_deadline",
			readDeadline:     180 * time.Second,
			pingInterval:     0,
			wantReadDeadline: 180 * time.Second,
			wantPingInterval: 30 * time.Second,
		},
		{
			name:             "short_custom_read_deadline",
			readDeadline:     300 * time.Millisecond,
			pingInterval:     0,
			wantReadDeadline: 300 * time.Millisecond,
			wantPingInterval: 100 * time.Millisecond,
		},
		{
			name:             "tiny_read_deadline_2ns",
			readDeadline:     2 * time.Nanosecond,
			pingInterval:     0,
			wantReadDeadline: 2 * time.Nanosecond,
			wantPingInterval: 1 * time.Nanosecond,
		},
		{
			name:             "tiny_read_deadline_1ns",
			readDeadline:     1 * time.Nanosecond,
			pingInterval:     0,
			wantReadDeadline: 1 * time.Nanosecond,
			wantPingInterval: 1 * time.Nanosecond,
		},
		{
			name:             "negative_ping_interval_uses_default",
			readDeadline:     300 * time.Millisecond,
			pingInterval:     -5 * time.Second,
			wantReadDeadline: 300 * time.Millisecond,
			wantPingInterval: 100 * time.Millisecond,
		},
		{
			name:             "explicit_valid_ping_interval_with_explicit_read_deadline",
			readDeadline:     90 * time.Second,
			pingInterval:     10 * time.Second,
			wantReadDeadline: 90 * time.Second,
			wantPingInterval: 10 * time.Second,
		},
		{
			name:             "explicit_valid_ping_interval_with_default_read_deadline",
			readDeadline:     0,
			pingInterval:     10 * time.Second,
			wantReadDeadline: 90 * time.Second,
			wantPingInterval: 10 * time.Second,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Config{
				ServerWSURL:  "ws://localhost:11806",
				AppName:      "billing",
				Handler:      noop,
				ReadDeadline: tc.readDeadline,
				PingInterval: tc.pingInterval,
			})
			if err != nil {
				t.Fatalf("expected valid config, got error: %v", err)
			}
			if c.cfg.ReadDeadline != tc.wantReadDeadline {
				t.Fatalf("cfg.ReadDeadline = %s, want %s", c.cfg.ReadDeadline, tc.wantReadDeadline)
			}
			if c.cfg.PingInterval != tc.wantPingInterval {
				t.Fatalf("cfg.PingInterval = %s, want %s", c.cfg.PingInterval, tc.wantPingInterval)
			}
			if c.cfg.PingInterval <= 0 {
				t.Fatalf("cfg.PingInterval = %s, must be positive", c.cfg.PingInterval)
			}
		})
	}

	invalidCases := []struct {
		name         string
		readDeadline time.Duration
		pingInterval time.Duration
	}{
		{
			name:         "equal_to_default_read_deadline",
			readDeadline: 0,
			pingInterval: 90 * time.Second,
		},
		{
			name:         "greater_than_default_read_deadline",
			readDeadline: 0,
			pingInterval: 120 * time.Second,
		},
		{
			name:         "equal_to_explicit_read_deadline",
			readDeadline: 300 * time.Millisecond,
			pingInterval: 300 * time.Millisecond,
		},
		{
			name:         "greater_than_explicit_read_deadline",
			readDeadline: 300 * time.Millisecond,
			pingInterval: 500 * time.Millisecond,
		},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			_, err := New(Config{
				ServerWSURL:  "ws://localhost:11806",
				AppName:      "billing",
				Handler:      noop,
				ReadDeadline: tc.readDeadline,
				PingInterval: tc.pingInterval,
			})
			if err == nil {
				t.Fatalf("expected error for PingInterval=%s ReadDeadline=%s, got nil", tc.pingInterval, tc.readDeadline)
			}
		})
	}
}

func TestClientIdleStaysConnectedPastReadDeadline(t *testing.T) {
	const (
		readDeadline = 240 * time.Millisecond
		idleWait     = 750 * time.Millisecond // > 3x ReadDeadline
		wantBody     = "still-alive"
	)

	type reqResult struct {
		id     string
		status int
		body   string
	}

	var connCount atomic.Int32
	var pingCount atomic.Int32
	connectedCh := make(chan struct{}, 4)
	sendReqCh := make(chan struct{}, 1)
	handledCh := make(chan *IncomingRequest, 1)
	responseCh := make(chan reqResult, 1)
	stopServerConns := make(chan struct{})

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
		connCount.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		defer conn.Close()

		defaultPingHandler := conn.PingHandler()
		conn.SetPingHandler(func(appData string) error {
			pingCount.Add(1)
			return defaultPingHandler(appData)
		})

		connDone := make(chan struct{})
		defer close(connDone)

		go func() {
			select {
			case <-stopServerConns:
				_ = conn.Close()
			case <-connDone:
			}
		}()

		go func() {
			select {
			case <-sendReqCh:
				meta := tunnelRequestMeta{
					Type:    "http_request",
					ID:      "req-after-idle",
					AppName: "keepalive-app",
					Method:  http.MethodGet,
					Path:    "/alive",
					HasBody: false,
				}
				if err := conn.WriteJSON(meta); err != nil {
					t.Errorf("write request meta after idle: %v", err)
				}
			case <-connDone:
			}
		}()

		select {
		case connectedCh <- struct{}{}:
		default:
		}

		var status int
		var expectBody bool
		var bodyBuf bytes.Buffer

		for {
			msgType, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			switch msgType {
			case websocket.TextMessage:
				var frame tunnelStreamFrame
				if err := json.Unmarshal(payload, &frame); err != nil {
					continue
				}
				switch frame.Type {
				case "http_response_start":
					status = frame.Status
				case "http_response_chunk":
					expectBody = frame.HasBody
				case "http_response_end":
					select {
					case responseCh <- reqResult{id: frame.ID, status: status, body: bodyBuf.String()}:
					default:
					}
				}
			case websocket.BinaryMessage:
				if expectBody {
					bodyBuf.Write(payload)
					expectBody = false
				}
			}
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(stopServerConns)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	client, err := New(Config{
		ServerWSURL:   wsURL,
		AppName:       "keepalive-app",
		ReadDeadline:  readDeadline, // auto PingInterval = 80ms
		ReconnectBase: 50 * time.Millisecond,
		Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
			handledCh <- req
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(wantBody))
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- client.Run(ctx)
	}()

	select {
	case <-connectedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for initial connection")
	}

	time.Sleep(idleWait)

	if got := connCount.Load(); got != 1 {
		t.Fatalf("connection count after idle period = %d, want 1 (unexpected disconnect)", got)
	}
	if got := pingCount.Load(); got < 3 {
		t.Fatalf("server received %d keep-alive ping frames during %s idle period, want >= 3", got, idleWait)
	}

	// Send a tunneled HTTP request after the idle period to confirm the tunnel is still usable.
	sendReqCh <- struct{}{}

	select {
	case req := <-handledCh:
		if req.ID != "req-after-idle" || req.Path != "/alive" {
			t.Fatalf("unexpected request handled: id=%q path=%q", req.ID, req.Path)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for handler to receive post-idle request")
	}

	select {
	case res := <-responseCh:
		if res.id != "req-after-idle" {
			t.Fatalf("response id = %q, want %q", res.id, "req-after-idle")
		}
		if res.status != http.StatusOK {
			t.Fatalf("response status = %d, want %d", res.status, http.StatusOK)
		}
		if res.body != wantBody {
			t.Fatalf("response body = %q, want %q", res.body, wantBody)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for post-idle http_response_end")
	}

	if got := connCount.Load(); got != 1 {
		t.Fatalf("final connection count = %d, want 1", got)
	}

	cancel()
	select {
	case err := <-runErrCh:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected Run exit error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for client shutdown")
	}
}

func TestClientHandlesServerPingAndKeepsAlive(t *testing.T) {
	const (
		readDeadline       = 240 * time.Millisecond
		serverPingInterval = 60 * time.Millisecond
		minAliveDuration   = 620 * time.Millisecond // > 2.5x ReadDeadline
		minPongCount       = 10
	)

	var connCount atomic.Int32
	connectedCh := make(chan struct{}, 4)
	pongCh := make(chan string, 64)
	stopServerConns := make(chan struct{})

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
		connCount.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		defer conn.Close()

		// Suppress Pong replies to client pings so only server-initiated pings can keep the connection alive.
		conn.SetPingHandler(func(string) error { return nil })
		conn.SetPongHandler(func(appData string) error {
			select {
			case pongCh <- appData:
			default:
			}
			return nil
		})

		connDone := make(chan struct{})
		defer close(connDone)

		go func() {
			select {
			case <-stopServerConns:
				_ = conn.Close()
			case <-connDone:
			}
		}()

		select {
		case connectedCh <- struct{}{}:
		default:
		}

		go func() {
			ticker := time.NewTicker(serverPingInterval)
			defer ticker.Stop()

			seq := 0
			for {
				select {
				case <-connDone:
					return
				case <-ticker.C:
					seq++
					payload := fmt.Sprintf("srv-ping-%d", seq)
					if err := conn.WriteControl(websocket.PingMessage, []byte(payload), time.Now().Add(time.Second)); err != nil {
						return
					}
				}
			}
		}()

		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(stopServerConns)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	client, err := New(Config{
		ServerWSURL:   wsURL,
		AppName:       "server-ping-app",
		ReadDeadline:  readDeadline,
		ReconnectBase: 50 * time.Millisecond,
		Handler:       func(context.Context, *IncomingRequest, *ResponseWriter) {},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- client.Run(ctx)
	}()

	select {
	case <-connectedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for connection")
	}

	connectedAt := time.Now()
	timeout := time.After(4 * time.Second)
	received := 0

	for received < minPongCount || time.Since(connectedAt) < minAliveDuration {
		select {
		case got := <-pongCh:
			received++
			want := fmt.Sprintf("srv-ping-%d", received)
			if got != want {
				t.Fatalf("pong #%d payload = %q, want %q", received, got, want)
			}
		case <-timeout:
			t.Fatalf("timed out waiting for server ping/pong keep-alive (received=%d, elapsed=%s)", received, time.Since(connectedAt))
		}
	}

	if got := connCount.Load(); got != 1 {
		t.Fatalf("connection count = %d, want 1 (client disconnected despite server-initiated pings)", got)
	}

	cancel()
	select {
	case err := <-runErrCh:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected Run exit error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for client shutdown")
	}
}

func TestClientTimeoutAndReconnectOnDeadPeer(t *testing.T) {
	const (
		readDeadline  = 180 * time.Millisecond
		reconnectBase = 30 * time.Millisecond
	)

	var connCount atomic.Int32
	conn1Ch := make(chan struct{}, 1)
	conn2Ch := make(chan struct{}, 1)
	stopServerConns := make(chan struct{})

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
		n := connCount.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed on conn #%d: %v", n, err)
			return
		}
		defer conn.Close()

		connDone := make(chan struct{})
		defer close(connDone)

		go func() {
			select {
			case <-stopServerConns:
				_ = conn.Close()
			case <-connDone:
			}
		}()

		if n == 1 {
			// Simulate an unresponsive/dead peer: never send Pong replies or any frames.
			conn.SetPingHandler(func(string) error { return nil })
			select {
			case conn1Ch <- struct{}{}:
			default:
			}
		} else if n == 2 {
			select {
			case conn2Ch <- struct{}{}:
			default:
			}
		}

		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(stopServerConns)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	client, err := New(Config{
		ServerWSURL:   wsURL,
		AppName:       "dead-peer-app",
		ReadDeadline:  readDeadline,
		ReconnectBase: reconnectBase,
		ReconnectMax:  200 * time.Millisecond,
		Handler:       func(context.Context, *IncomingRequest, *ResponseWriter) {},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- client.Run(ctx)
	}()

	select {
	case <-conn1Ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for initial dead-peer connection")
	}

	select {
	case <-conn2Ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for client to time out and reconnect (connCount=%d)", connCount.Load())
	}

	// Verify connection #2 stays healthy past ReadDeadline.
	time.Sleep(readDeadline + 100*time.Millisecond)
	if got := connCount.Load(); got != 2 {
		t.Fatalf("connection count = %d, want 2", got)
	}

	cancel()
	select {
	case err := <-runErrCh:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected Run exit error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for client shutdown")
	}
}

func TestClientReconnectBackoffReset(t *testing.T) {
	t.Run("resets_after_healthy_session", func(t *testing.T) {
		const (
			reconnectBase = 80 * time.Millisecond
			reconnectMax  = 640 * time.Millisecond
			healthyHold   = 200 * time.Millisecond // >= ReconnectBase with generous margin
		)

		var attempts atomic.Int32
		attempt3EndCh := make(chan time.Time, 1)
		attempt4StartCh := make(chan time.Time, 1)
		attempt4DropCh := make(chan time.Time, 1)
		attempt5StartCh := make(chan time.Time, 1)
		stopServerConns := make(chan struct{})

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			now := time.Now()

			// Attempts 1-3 fail with HTTP 503, escalating backoff: 80ms -> 160ms -> 320ms (next would be 640ms).
			if n <= 3 {
				if n == 3 {
					attempt3EndCh <- time.Now()
				}
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}

			if n == 4 {
				attempt4StartCh <- now
			} else if n == 5 {
				attempt5StartCh <- now
			}

			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Errorf("upgrade failed on attempt #%d: %v", n, err)
				return
			}
			defer conn.Close()

			connDone := make(chan struct{})
			defer close(connDone)

			go func() {
				select {
				case <-stopServerConns:
					_ = conn.Close()
				case <-connDone:
				}
			}()

			if n == 4 {
				// Keep the session healthy for >= ReconnectBase, then drop it.
				go func() {
					timer := time.NewTimer(healthyHold)
					defer timer.Stop()
					select {
					case <-timer.C:
						_ = conn.Close()
						attempt4DropCh <- time.Now()
					case <-connDone:
					}
				}()
			}

			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		})

		srv := httptest.NewServer(mux)
		defer srv.Close()
		defer close(stopServerConns)

		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

		client, err := New(Config{
			ServerWSURL:   wsURL,
			AppName:       "backoff-reset-app",
			ReconnectBase: reconnectBase,
			ReconnectMax:  reconnectMax,
			ReadDeadline:  5 * time.Second,
			Handler:       func(context.Context, *IncomingRequest, *ResponseWriter) {},
		})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- client.Run(ctx)
		}()

		var attempt3End, attempt4Start, attempt4Drop, attempt5Start time.Time
		select {
		case attempt3End = <-attempt3EndCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for attempt 3")
		}
		select {
		case attempt4Start = <-attempt4StartCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for attempt 4")
		}
		select {
		case attempt4Drop = <-attempt4DropCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for attempt 4 drop")
		}
		select {
		case attempt5Start = <-attempt5StartCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for attempt 5")
		}

		escalatedDelay := attempt4Start.Sub(attempt3End)
		if escalatedDelay < 220*time.Millisecond {
			t.Fatalf("escalated delay before healthy session = %s, want >= 220ms (expected ~320ms)", escalatedDelay)
		}

		resetDelay := attempt5Start.Sub(attempt4Drop)
		if resetDelay >= 350*time.Millisecond {
			t.Fatalf("reconnect delay after healthy session = %s, want < 350ms (expected reset to ~%s instead of %s)", resetDelay, reconnectBase, reconnectMax)
		}
		if resetDelay < 40*time.Millisecond {
			t.Fatalf("reconnect delay after healthy session = %s, want >= 40ms (expected ~%s)", resetDelay, reconnectBase)
		}

		cancel()
		select {
		case err := <-runErrCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected Run exit error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for client shutdown")
		}
	})

	t.Run("does_not_reset_on_immediate_drop", func(t *testing.T) {
		const (
			reconnectBase = 200 * time.Millisecond
			reconnectMax  = 800 * time.Millisecond
		)

		var attempts atomic.Int32
		attempt2DropCh := make(chan time.Time, 1)
		attempt3StartCh := make(chan time.Time, 1)
		stopServerConns := make(chan struct{})

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			now := time.Now()

			// Attempt 1 fails with HTTP 503 -> sleeps 200ms, next backoff becomes 400ms.
			if n == 1 {
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}

			if n == 3 {
				attempt3StartCh <- now
			}

			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Errorf("upgrade failed on attempt #%d: %v", n, err)
				return
			}
			defer conn.Close()

			// Attempt 2 connects and drops immediately (< ReconnectBase), so backoff must stay at 400ms.
			if n == 2 {
				_ = conn.Close()
				attempt2DropCh <- time.Now()
				return
			}

			connDone := make(chan struct{})
			defer close(connDone)

			go func() {
				select {
				case <-stopServerConns:
					_ = conn.Close()
				case <-connDone:
				}
			}()

			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		})

		srv := httptest.NewServer(mux)
		defer srv.Close()
		defer close(stopServerConns)

		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

		client, err := New(Config{
			ServerWSURL:   wsURL,
			AppName:       "backoff-immediate-drop-app",
			ReconnectBase: reconnectBase,
			ReconnectMax:  reconnectMax,
			ReadDeadline:  5 * time.Second,
			Handler:       func(context.Context, *IncomingRequest, *ResponseWriter) {},
		})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- client.Run(ctx)
		}()

		var dropAt, attempt3Start time.Time
		select {
		case dropAt = <-attempt2DropCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for attempt 2 immediate drop")
		}
		select {
		case attempt3Start = <-attempt3StartCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for attempt 3")
		}

		delay := attempt3Start.Sub(dropAt)
		if delay < 300*time.Millisecond {
			t.Fatalf("reconnect delay after immediate drop = %s, want >= 300ms (expected escalated ~400ms, not reset to %s)", delay, reconnectBase)
		}

		cancel()
		select {
		case err := <-runErrCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected Run exit error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for client shutdown")
		}
	})
}
