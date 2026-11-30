package gara

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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
	mux.HandleFunc("GET /__register/{application_name}", func(w http.ResponseWriter, r *http.Request) {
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
