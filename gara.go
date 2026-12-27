package gara

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// IncomingRequest represents an HTTP request tunneled from the primary HTTP/HTTPS server.
type IncomingRequest struct {
	ID      string
	AppName string
	AppID   string
	StartTS int64 // Original request start time from the gara server in Unix nanoseconds.
	Method  string
	Path    string
	Query   string
	Headers http.Header
	Body    []byte
}

// StartTime converts StartTS (Unix nanoseconds) into a time.Time.
// Returns the zero time.Time if StartTS is not set (<= 0).
func (r *IncomingRequest) StartTime() time.Time {
	if r == nil || r.StartTS <= 0 {
		return time.Time{}
	}
	return time.Unix(0, r.StartTS)
}

// Handler processes a tunneled HTTP request using a streaming-capable ResponseWriter.
type Handler func(ctx context.Context, req *IncomingRequest, w *ResponseWriter)

// Config configures the internal WebSocket tunnel client.
type Config struct {
	ServerWSURL     string // e.g. "ws://localhost:11806" or "wss://localhost:9443"
	AppName         string // e.g. "billing"
	AppID           string // Optional UUID sent as the "app_id" header during WS start
	Handler         Handler
	Headers         http.Header // Optional auth/start headers sent during WS handshake
	TLSClientConfig *tls.Config
	ReconnectBase   time.Duration
	ReconnectMax    time.Duration
	WriteTimeout    time.Duration
	ReadDeadline    time.Duration
	// PingInterval is the interval between client-initiated WebSocket keep-alive ping frames.
	// If <= 0, it defaults to 30s (capped below ReadDeadline). Must be less than ReadDeadline when set.
	PingInterval time.Duration
	// AuthID is the optional auth identifier paired with SecretText to validate
	// incoming request JWT Authorization tokens via ValidateJWT with in-memory caching.
	AuthID string
	// SecretText is the optional secret text paired with AuthID to validate
	// incoming request JWT Authorization tokens via ValidateJWT with in-memory caching.
	// Automatic request JWT validation is enabled only when both AuthID and SecretText are non-empty.
	SecretText string
}

type tunnelRequestMeta struct {
	Type    string              `json:"type"`
	ID      string              `json:"id"`
	AppName string              `json:"app_name"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Query   string              `json:"query"`
	Headers map[string][]string `json:"headers"`
	HasBody bool                `json:"has_body"`
	AppID   string              `json:"app_id,omitempty"`
	StartTS int64               `json:"start_ts,omitempty"`
}

type tunnelStreamFrame struct {
	Type    string              `json:"type"`
	ID      string              `json:"id"`
	Status  int                 `json:"status,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	HasBody bool                `json:"has_body,omitempty"`
	Error   string              `json:"error,omitempty"`
}

type wsSession struct {
	conn         *websocket.Conn
	writeMu      sync.Mutex
	writeTimeout time.Duration
}

func (s *wsSession) sendFrameAndBody(frame tunnelStreamFrame, chunk []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if len(chunk) > 0 {
		frame.HasBody = true
	}

	_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	if err := s.conn.WriteJSON(frame); err != nil {
		return err
	}

	if len(chunk) > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
		if err := s.conn.WriteMessage(websocket.BinaryMessage, chunk); err != nil {
			return err
		}
	}
	return nil
}

// ResponseWriter supports both buffered small responses and incremental streaming
// over the WebSocket tunnel protocol.
type ResponseWriter struct {
	session *wsSession
	reqID   string

	mu          sync.Mutex
	header      http.Header
	status      int
	started     bool
	ended       bool
	pendingBuf  bytes.Buffer // Holds small writes until Flush() or Close()
	streamChunk bool
}

func newResponseWriter(session *wsSession, reqID string) *ResponseWriter {
	return &ResponseWriter{
		session: session,
		reqID:   reqID,
		header:  make(http.Header),
		status:  http.StatusOK,
	}
}

func (rw *ResponseWriter) Header() http.Header {
	return rw.header
}

func (rw *ResponseWriter) WriteHeader(statusCode int) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.started || rw.ended {
		return
	}
	if statusCode > 0 {
		rw.status = statusCode
	}
}

func (rw *ResponseWriter) ensureStartedLocked() error {
	if rw.started {
		return nil
	}
	rw.started = true

	hdrCopy := make(map[string][]string, len(rw.header))
	for k, vals := range rw.header {
		copied := make([]string, len(vals))
		copy(copied, vals)
		hdrCopy[k] = copied
	}

	return rw.session.sendFrameAndBody(tunnelStreamFrame{
		Type:    "http_response_start",
		ID:      rw.reqID,
		Status:  rw.status,
		Headers: hdrCopy,
	}, nil)
}

func (rw *ResponseWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.ended {
		return 0, errors.New("response writer already closed")
	}

	if !rw.started {
		if err := rw.ensureStartedLocked(); err != nil {
			return 0, err
		}
	}

	// If streaming mode is active or chunk exceeds 32 KB, send immediately as a binary frame.
	const immediateThreshold = 32 * 1024
	if rw.streamChunk || rw.pendingBuf.Len()+len(p) >= immediateThreshold {
		if rw.pendingBuf.Len() > 0 {
			bufBytes := append([]byte(nil), rw.pendingBuf.Bytes()...)
			rw.pendingBuf.Reset()
			if err := rw.session.sendFrameAndBody(tunnelStreamFrame{
				Type: "http_response_chunk",
				ID:   rw.reqID,
			}, bufBytes); err != nil {
				return 0, err
			}
		}

		if len(p) > 0 {
			copyChunk := append([]byte(nil), p...)
			if err := rw.session.sendFrameAndBody(tunnelStreamFrame{
				Type: "http_response_chunk",
				ID:   rw.reqID,
			}, copyChunk); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}

	return rw.pendingBuf.Write(p)
}

// Flush pushes headers and any buffered bytes immediately as a streaming chunk.
func (rw *ResponseWriter) Flush() error {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.ended {
		return nil
	}
	rw.streamChunk = true

	if !rw.started {
		if err := rw.ensureStartedLocked(); err != nil {
			return err
		}
	}

	if rw.pendingBuf.Len() > 0 {
		bufBytes := append([]byte(nil), rw.pendingBuf.Bytes()...)
		rw.pendingBuf.Reset()
		return rw.session.sendFrameAndBody(tunnelStreamFrame{
			Type: "http_response_chunk",
			ID:   rw.reqID,
		}, bufBytes)
	}
	return nil
}

// WriteStream copies from an io.Reader in chunks directly to the tunnel stream.
func (rw *ResponseWriter) WriteStream(r io.Reader, chunkSize int) (int64, error) {
	if chunkSize <= 0 {
		chunkSize = 32 * 1024
	}
	if err := rw.Flush(); err != nil {
		return 0, err
	}

	buf := make([]byte, chunkSize)
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			written, wErr := rw.Write(buf[:n])
			total += int64(written)
			if wErr != nil {
				return total, wErr
			}
			if fErr := rw.Flush(); fErr != nil {
				return total, fErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
}

// WriteError sends an error response and ends the stream.
func (rw *ResponseWriter) WriteError(statusCode int, msg string) {
	rw.mu.Lock()
	if rw.ended {
		rw.mu.Unlock()
		return
	}
	if !rw.started {
		rw.status = statusCode
		_ = rw.ensureStartedLocked()
	}
	if rw.pendingBuf.Len() > 0 {
		bufBytes := append([]byte(nil), rw.pendingBuf.Bytes()...)
		rw.pendingBuf.Reset()
		_ = rw.session.sendFrameAndBody(tunnelStreamFrame{
			Type: "http_response_chunk",
			ID:   rw.reqID,
		}, bufBytes)
	}
	rw.ended = true
	rw.mu.Unlock()

	_ = rw.session.sendFrameAndBody(tunnelStreamFrame{
		Type:  "http_response_end",
		ID:    rw.reqID,
		Error: msg,
	}, nil)
}

func (rw *ResponseWriter) finish() {
	rw.mu.Lock()
	if rw.ended {
		rw.mu.Unlock()
		return
	}
	if !rw.started {
		_ = rw.ensureStartedLocked()
	}
	if rw.pendingBuf.Len() > 0 {
		bufBytes := append([]byte(nil), rw.pendingBuf.Bytes()...)
		rw.pendingBuf.Reset()
		_ = rw.session.sendFrameAndBody(tunnelStreamFrame{
			Type: "http_response_chunk",
			ID:   rw.reqID,
		}, bufBytes)
	}
	rw.ended = true
	rw.mu.Unlock()

	_ = rw.session.sendFrameAndBody(tunnelStreamFrame{
		Type: "http_response_end",
		ID:   rw.reqID,
	}, nil)
}

// Client starts an application with the tunnel server and dispatches incoming requests.
type Client struct {
	cfg        Config
	tokenCache *jwtTokenCache
	nowFunc    func() time.Time
}

func isValidUUID(val string) bool {
	if len(val) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := val[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func getHeaderAppID(h http.Header) string {
	if h == nil {
		return ""
	}
	if v := strings.TrimSpace(h.Get("app_id")); v != "" {
		return v
	}
	if vals, ok := h["app_id"]; ok && len(vals) > 0 {
		return strings.TrimSpace(vals[0])
	}
	return ""
}

func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.ServerWSURL) == "" {
		return nil, errors.New("ServerWSURL is required")
	}
	if strings.TrimSpace(cfg.AppName) == "" {
		return nil, errors.New("AppName is required")
	}
	if cfg.Handler == nil {
		return nil, errors.New("Handler is required")
	}

	cfg.AppID = strings.TrimSpace(cfg.AppID)
	if cfg.AppID == "" {
		cfg.AppID = getHeaderAppID(cfg.Headers)
	}
	if cfg.AppID != "" && !isValidUUID(cfg.AppID) {
		return nil, errors.New("AppID must be a valid UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")
	}
	cfg.AuthID = strings.TrimSpace(cfg.AuthID)

	if cfg.Headers != nil {
		cfg.Headers = cfg.Headers.Clone()
	}

	if cfg.ReconnectBase <= 0 {
		cfg.ReconnectBase = 500 * time.Millisecond
	}
	if cfg.ReconnectMax <= 0 {
		cfg.ReconnectMax = 15 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 15 * time.Second
	}
	if cfg.ReadDeadline <= 0 {
		cfg.ReadDeadline = 90 * time.Second
	}
	if cfg.PingInterval > 0 && cfg.PingInterval >= cfg.ReadDeadline {
		return nil, errors.New("PingInterval must be less than ReadDeadline")
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 30 * time.Second
		if maxPing := cfg.ReadDeadline / 3; maxPing < cfg.PingInterval {
			if maxPing > 0 {
				cfg.PingInterval = maxPing
			} else {
				cfg.PingInterval = max(cfg.ReadDeadline/2, time.Nanosecond)
			}
		}
	}
	if cfg.TLSClientConfig == nil {
		cfg.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &Client{
		cfg:        cfg,
		tokenCache: newJWTTokenCache(defaultJWTCacheSweepInterval),
		nowFunc:    time.Now,
	}, nil
}

func (c *Client) now() time.Time {
	if c == nil || c.nowFunc == nil {
		return time.Now()
	}
	return c.nowFunc()
}

// ValidateToken validates a compact JWT signed with id + strconv.FormatInt(timestamp, 10) + secret,
// caching valid tokens in memory until expiration or explicit invalidation.
func (c *Client) ValidateToken(id string, timestamp int64, secret, token string) (bool, error) {
	now := c.now()
	if token != "" && c != nil && c.tokenCache != nil {
		switch c.tokenCache.check(token, now) {
		case tokenCacheValid:
			return true, nil
		case tokenCacheExpired:
			return false, ErrJWTExpired
		}
	}

	exp, ok, err := validateJWTWithExpAt(id, timestamp, secret, token, now)
	if !ok || err != nil {
		return false, err
	}

	if c != nil && c.tokenCache != nil {
		c.tokenCache.set(token, exp, now)
	}
	return true, nil
}

// InvalidateToken evicts a previously cached JWT from the client's in-memory token cache.
func (c *Client) InvalidateToken(token string) {
	if c == nil || c.tokenCache == nil || token == "" {
		return
	}
	c.tokenCache.delete(token)
}

func (c *Client) handshakeHeaders() http.Header {
	var headers http.Header
	if c.cfg.Headers != nil {
		headers = c.cfg.Headers.Clone()
	}
	if c.cfg.AppID != "" {
		if headers == nil {
			headers = make(http.Header)
		}
		headers.Del("app_id")
		delete(headers, "app_id")
		headers["app_id"] = []string{c.cfg.AppID}
	}
	return headers
}

func (c *Client) startURL() (string, error) {
	base := strings.TrimRight(c.cfg.ServerWSURL, "/")
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/__start/" + url.PathEscape(c.cfg.AppName)
	return u.String(), nil
}

// Run connects and stays started until ctx is canceled.
func (c *Client) Run(ctx context.Context) error {
	backoff := c.cfg.ReconnectBase

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		connectedAt, err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !connectedAt.IsZero() && time.Since(connectedAt) >= c.cfg.ReconnectBase {
			backoff = c.cfg.ReconnectBase
		}

		log.Printf("tunnelclient[%s]: disconnected (%v), reconnecting in %s", c.cfg.AppName, err, backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > c.cfg.ReconnectMax {
			backoff = c.cfg.ReconnectMax
		}
	}
}

func (c *Client) runOnce(ctx context.Context) (time.Time, error) {
	targetURL, err := c.startURL()
	if err != nil {
		return time.Time{}, err
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  c.cfg.TLSClientConfig,
	}

	conn, resp, err := dialer.DialContext(ctx, targetURL, c.handshakeHeaders())
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			if msg := strings.TrimSpace(string(body)); msg != "" {
				return time.Time{}, fmt.Errorf("dial %s (HTTP %d: %s): %w", targetURL, resp.StatusCode, msg, err)
			}
			return time.Time{}, fmt.Errorf("dial %s (HTTP %d): %w", targetURL, resp.StatusCode, err)
		}
		return time.Time{}, fmt.Errorf("dial %s: %w", targetURL, err)
	}
	connectedAt := time.Now()
	defer conn.Close()

	if c.cfg.AppID != "" {
		log.Printf("tunnelclient[%s]: started at %s (app_id=%s)", c.cfg.AppName, targetURL, c.cfg.AppID)
	} else {
		log.Printf("tunnelclient[%s]: started at %s", c.cfg.AppName, targetURL)
	}

	session := &wsSession{
		conn:         conn,
		writeTimeout: c.cfg.WriteTimeout,
	}

	// Close the WebSocket on context cancellation so ReadMessage unblocks cleanly.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseGoingAway, "client shutting down"),
				time.Now().Add(2*time.Second),
			)
			_ = conn.Close()
		case <-done:
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(c.cfg.ReadDeadline))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(c.cfg.ReadDeadline))
	})
	conn.SetPingHandler(func(appData string) error {
		if err := conn.SetReadDeadline(time.Now().Add(c.cfg.ReadDeadline)); err != nil {
			return err
		}
		err := conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(c.cfg.WriteTimeout))
		if errors.Is(err, websocket.ErrCloseSent) {
			return nil
		}
		return err
	})

	var reqWG sync.WaitGroup
	defer reqWG.Wait()

	pingDone := make(chan struct{})
	defer close(pingDone)
	go func() {
		ticker := time.NewTicker(c.cfg.PingInterval)
		defer ticker.Stop()

		pingWriteTimeout := c.cfg.WriteTimeout
		if c.cfg.PingInterval < pingWriteTimeout {
			pingWriteTimeout = c.cfg.PingInterval
		}

		for {
			select {
			case <-pingDone:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(pingWriteTimeout)); err != nil {
					select {
					case <-pingDone:
						return
					case <-ctx.Done():
						return
					default:
					}
					log.Printf("tunnelclient[%s]: keepalive ping failed: %v", c.cfg.AppName, err)
					_ = conn.Close()
					return
				}
			}
		}
	}()

	var currentMeta *tunnelRequestMeta

	for {
		msgType, payload, err := conn.ReadMessage()
		if err != nil {
			return connectedAt, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(c.cfg.ReadDeadline))

		switch msgType {
		case websocket.TextMessage:
			var meta tunnelRequestMeta
			if err := json.Unmarshal(payload, &meta); err != nil {
				log.Printf("tunnelclient[%s]: invalid request metadata JSON: %v", c.cfg.AppName, err)
				continue
			}
			if meta.Type != "http_request" || meta.ID == "" {
				continue
			}

			if meta.HasBody {
				mCopy := meta
				currentMeta = &mCopy
			} else {
				currentMeta = nil
				reqWG.Add(1)
				go func(m tunnelRequestMeta) {
					defer reqWG.Done()
					c.dispatchRequest(ctx, session, m, nil)
				}(meta)
			}

		case websocket.BinaryMessage:
			if currentMeta == nil {
				log.Printf("tunnelclient[%s]: received unexpected binary frame (%d bytes)", c.cfg.AppName, len(payload))
				continue
			}
			m := *currentMeta
			currentMeta = nil
			bodyCopy := append([]byte(nil), payload...)

			reqWG.Add(1)
			go func() {
				defer reqWG.Done()
				c.dispatchRequest(ctx, session, m, bodyCopy)
			}()
		}
	}
}

func (c *Client) dispatchRequest(ctx context.Context, session *wsSession, meta tunnelRequestMeta, body []byte) {
	hdr := make(http.Header, len(meta.Headers))
	for k, vals := range meta.Headers {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}

	req := &IncomingRequest{
		ID:      meta.ID,
		AppName: meta.AppName,
		AppID:   meta.AppID,
		StartTS: meta.StartTS,
		Method:  meta.Method,
		Path:    meta.Path,
		Query:   meta.Query,
		Headers: hdr,
		Body:    body,
	}

	rw := newResponseWriter(session, meta.ID)
	defer rw.finish()

	if req.Path == "/__logout" {
		if token, ok := extractAuthToken(req.Headers); ok && token != "" {
			c.InvalidateToken(token)
		}
		rw.WriteHeader(http.StatusOK)
		return
	}

	if c.cfg.AuthID != "" && c.cfg.SecretText != "" {
		if token, hasToken := extractAuthToken(req.Headers); hasToken {
			if valid, err := c.ValidateToken(c.cfg.AuthID, req.StartTS, c.cfg.SecretText, token); !valid {
				rw.WriteError(http.StatusUnauthorized, err.Error())
				return
			}
		}
	}

	c.cfg.Handler(ctx, req, rw)
}
