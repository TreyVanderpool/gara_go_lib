package tests

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const (
	defaultWSURL        = "ws://localhost:11806"
	defaultRegisterPath = "/__register"
	defaultDialTimeout  = 3 * time.Second
)

var appSeq atomic.Uint64

// testConfig holds connection settings for the live main gara WebSocket server.
// Override via environment variables:
//   - GARA_WS_URL: WebSocket base URL (default: ws://localhost:11806)
//   - GARA_REGISTER_PATH: WebSocket registration path prefix (default: /__register)
//   - GARA_INSECURE_TLS: set to "true" or "1" to skip TLS verification for wss://
//   - GARA_DIAL_TIMEOUT: Go duration for connection checks (default: 3s)
type testConfig struct {
	wsURL        *url.URL
	registerPath string
	insecureTLS  bool
	dialTimeout  time.Duration
}

func loadTestConfig(t *testing.T) testConfig {
	t.Helper()

	rawURL := strings.TrimSpace(os.Getenv("GARA_WS_URL"))
	if rawURL == "" {
		rawURL = defaultWSURL
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("invalid GARA_WS_URL %q: %v", rawURL, err)
	}
	if parsed.Scheme != "ws" && parsed.Scheme != "wss" {
		t.Fatalf("GARA_WS_URL %q must use ws:// or wss:// scheme", rawURL)
	}
	if parsed.Host == "" {
		t.Fatalf("GARA_WS_URL %q is missing host", rawURL)
	}

	regPath := strings.TrimSpace(os.Getenv("GARA_REGISTER_PATH"))
	if regPath == "" {
		regPath = defaultRegisterPath
	}
	regPath = "/" + strings.Trim(regPath, "/")

	insecureEnv := strings.ToLower(strings.TrimSpace(os.Getenv("GARA_INSECURE_TLS")))
	insecureTLS := insecureEnv == "true" || insecureEnv == "1" || insecureEnv == "yes"

	timeout := defaultDialTimeout
	if rawTimeout := strings.TrimSpace(os.Getenv("GARA_DIAL_TIMEOUT")); rawTimeout != "" {
		d, err := time.ParseDuration(rawTimeout)
		if err != nil || d <= 0 {
			t.Fatalf("invalid GARA_DIAL_TIMEOUT %q: %v", rawTimeout, err)
		}
		timeout = d
	}

	return testConfig{
		wsURL:        parsed,
		registerPath: regPath,
		insecureTLS:  insecureTLS,
		dialTimeout:  timeout,
	}
}

func (c testConfig) tcpAddress() string {
	host := c.wsURL.Host
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if c.wsURL.Scheme == "wss" {
		return net.JoinHostPort(host, "443")
	}
	return net.JoinHostPort(host, "80")
}

func (c testConfig) registerURL(appName string) string {
	u := *c.wsURL
	basePath := strings.TrimRight(u.Path, "/")
	if appName == "" {
		u.Path = basePath + c.registerPath + "/"
	} else {
		u.Path = basePath + c.registerPath + "/" + url.PathEscape(appName)
	}
	return u.String()
}

func (c testConfig) rawWSURL(path string) string {
	u := *c.wsURL
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(path, "/")
	return u.String()
}

func (c testConfig) httpURL(path string) string {
	u := *c.wsURL
	if u.Scheme == "wss" {
		u.Scheme = "https"
	} else {
		u.Scheme = "http"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(path, "/")
	return u.String()
}

func (c testConfig) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.insecureTLS,
	}
}

func (c testConfig) dialer() *websocket.Dialer {
	return &websocket.Dialer{
		HandshakeTimeout: c.dialTimeout,
		TLSClientConfig:  c.tlsConfig(),
	}
}

func (c testConfig) httpClient() *http.Client {
	return &http.Client{
		Timeout: c.dialTimeout,
		Transport: &http.Transport{
			TLSClientConfig: c.tlsConfig(),
		},
	}
}

// requireServerRunning verifies the main gara WebSocket server is reachable.
// If the server is not up and running, the test fails immediately (never skipped).
func requireServerRunning(t *testing.T, cfg testConfig) {
	t.Helper()

	addr := cfg.tcpAddress()
	conn, err := net.DialTimeout("tcp", addr, cfg.dialTimeout)
	if err != nil {
		t.Fatalf(
			"main gara WebSocket server is not up and running at %s (tcp %s): %v — start the gara server or set GARA_WS_URL",
			cfg.wsURL.String(), addr, err,
		)
	}
	_ = conn.Close()
}

// dialRegisterWS connects to /__register/{appName} and fails the test if the server
// is unreachable or rejects the WebSocket upgrade.
func dialRegisterWS(t *testing.T, cfg testConfig, appName string, headers http.Header) (*websocket.Conn, *http.Response) {
	t.Helper()

	target := cfg.registerURL(appName)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.dialTimeout)
	defer cancel()

	conn, resp, err := cfg.dialer().DialContext(ctx, target, headers)
	if err != nil {
		statusInfo := ""
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			statusInfo = fmt.Sprintf(" (HTTP %d: %s)", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		t.Fatalf("failed to connect WebSocket to main gara server at %s%s: %v", target, statusInfo, err)
	}

	t.Cleanup(func() {
		closeWSGracefully(conn)
	})

	return conn, resp
}

func closeWSGracefully(conn *websocket.Conn) {
	if conn == nil {
		return
	}
	_ = conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseGoingAway, "test finished"),
		time.Now().Add(1*time.Second),
	)
	_ = conn.Close()
}

// checkPingPong sends a WebSocket ping frame with payload and waits for a matching pong
// from the main gara server within timeout. Safe to call from worker goroutines.
func checkPingPong(conn *websocket.Conn, payload string, timeout time.Duration) error {
	pongCh := make(chan string, 1)
	readErrCh := make(chan error, 1)

	conn.SetPongHandler(func(appData string) error {
		select {
		case pongCh <- appData:
		default:
		}
		return nil
	})

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				readErrCh <- err
				return
			}
		}
	}()

	if err := conn.WriteControl(websocket.PingMessage, []byte(payload), time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("failed to send WebSocket ping: %w", err)
	}

	select {
	case got := <-pongCh:
		if got != payload {
			return fmt.Errorf("pong payload mismatch: expected %q, got %q", payload, got)
		}
		return nil
	case err := <-readErrCh:
		return fmt.Errorf("WebSocket connection closed while waiting for pong: %w", err)
	case <-time.After(timeout):
		return fmt.Errorf("timed out after %s waiting for WebSocket pong from main gara server", timeout)
	}
}

// verifyPingPong sends a WebSocket ping frame with payload and fails the test if a
// matching pong is not received within timeout. Must be called from the test goroutine.
func verifyPingPong(t *testing.T, conn *websocket.Conn, payload string, timeout time.Duration) {
	t.Helper()
	if err := checkPingPong(conn, payload, timeout); err != nil {
		t.Fatalf("%v", err)
	}
}

func uniqueAppName(prefix string) string {
	n := appSeq.Add(1)
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano()%100000, n)
}

// logBuffer captures standard library log output safely across goroutines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (lb *logBuffer) Write(p []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.Write(p)
}

func (lb *logBuffer) String() string {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.String()
}

func (lb *logBuffer) Contains(substr string) bool {
	return strings.Contains(lb.String(), substr)
}

func captureStdLog(t *testing.T) *logBuffer {
	t.Helper()
	buf := &logBuffer{}
	origOut := log.Writer()
	log.SetOutput(io.MultiWriter(origOut, buf))
	t.Cleanup(func() {
		log.SetOutput(origOut)
	})
	return buf
}
