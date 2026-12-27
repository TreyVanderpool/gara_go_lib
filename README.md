# gara_go_lib

Go client library (`package gara`) for connecting backend applications to a **Gara** server over its internal WebSocket tunnel (`/__start/{application_name}`) and handling tunneled HTTP/HTTPS requests.

## How It Works

1. The **Gara** server listens for public HTTP/HTTPS traffic and runs an internal WebSocket start server (default port `11806`).
2. Your Go application creates a `gara.Client` with an `AppName` (for example, `"billing"`) and calls `client.Run(ctx)`.
3. The client opens a persistent WebSocket connection to `<ServerWSURL>/__start/<AppName>` and automatically reconnects with exponential backoff if the connection drops.
4. When the Gara server receives an HTTP/HTTPS request at `/<AppName>/<path>`, it strips the `/<AppName>` prefix and forwards the request metadata and body over the WebSocket tunnel to a start client worker.
5. Your `gara.Handler` processes the `*gara.IncomingRequest` and writes a buffered or streaming response via `*gara.ResponseWriter`, which Gara streams back to the original HTTP caller.

For example, an external request to:

```text
POST https://<gara-host>/billing/invoices?status=open
```

is delivered to the `"billing"` client handler as:

- `req.AppName` = `"billing"`
- `req.AppID` = optional UUID from the incoming `app_id` header (empty if not provided)
- `req.StartTS` = Unix nanosecond timestamp (`int64`) captured when the Gara server received the request (call `req.StartTime()` to convert to `time.Time`)
- `req.Method` = `"POST"`
- `req.Path` = `"/invoices"` (requests to `/billing` arrive as `"/"`)
- `req.Query` = `"status=open"`
- `req.Headers` = forwarded HTTP headers
- `req.Body` = raw request body bytes

## Requirements

- Go 1.23+
- A running **Gara** server with its internal WebSocket start port reachable from your application

## Quick Start

```go
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	gara "github.com/TreyVanderpool/gara_go_lib"
)

func handleRequest(ctx context.Context, req *gara.IncomingRequest, w *gara.ResponseWriter) {
	switch req.Path {
	// 1. Standard JSON response (buffered automatically for small payloads)
	case "/ping":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"app":       req.AppName,
			"appID":     req.AppID,
			"startTS":   req.StartTS,
			"elapsedMs": time.Since(req.StartTime()).Milliseconds(),
			"method":    req.Method,
			"path":      req.Path,
			"query":     req.Query,
			"bodyLen":   len(req.Body),
		})

	// 2. Incremental streaming response (e.g., NDJSON / SSE)
	case "/stream":
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		if err := w.Flush(); err != nil {
			log.Printf("flush headers error: %v", err)
			return
		}

		for i := 1; i <= 5; i++ {
			select {
			case <-ctx.Done():
				return
			default:
			}
			line := fmt.Sprintf("{\"seq\":%d,\"time\":%q}\n", i, time.Now().UTC().Format(time.RFC3339Nano))
			if _, err := w.Write([]byte(line)); err != nil {
				log.Printf("stream write error: %v", err)
				return
			}
			if err := w.Flush(); err != nil {
				log.Printf("stream flush error: %v", err)
				return
			}
			time.Sleep(250 * time.Millisecond)
		}

	// 3. Stream directly from an io.Reader (files, large payloads, etc.)
	case "/download":
		payload := bytes.Repeat([]byte("chunk-data-0123456789abcdef\n"), 4096)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if n, err := w.WriteStream(bytes.NewReader(payload), 16*1024); err != nil {
			log.Printf("WriteStream failed after %d bytes: %v", n, err)
		}

	// 4. Error response
	default:
		w.WriteError(http.StatusNotFound, fmt.Sprintf("unknown route %s", req.Path))
	}
}

func main() {
	client, err := gara.New(gara.Config{
		ServerWSURL: "ws://localhost:11806",
		AppName:     "billing",
		AppID:       "550e8400-e29b-41d4-a716-446655440000", // Optional UUID sent as the app_id header
		Handler:     handleRequest,
	})
	if err != nil {
		log.Fatalf("failed to create gara client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := client.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("gara client stopped with error: %v", err)
	}
}
```

## Handling Requests and Writing Responses

### `gara.Handler`

```go
type Handler func(ctx context.Context, req *gara.IncomingRequest, w *gara.ResponseWriter)
```

Each incoming tunneled request is dispatched in its own goroutine, so your handler should be safe for concurrent execution. When the handler returns, the library automatically flushes any remaining buffered bytes and sends the `http_response_end` frame.

### `gara.IncomingRequest`

| Field | Type | Description |
| --- | --- | --- |
| `ID` | `string` | Unique tunnel request ID assigned by the Gara server |
| `AppName` | `string` | Start application name that matched the request |
| `AppID` | `string` | Optional UUID from the request's `app_id` header |
| `StartTS` | `int64` | Original request start timestamp from the Gara server in Unix nanoseconds (`time.Now().UnixNano()`); use `req.StartTime()` to convert to `time.Time` |
| `Method` | `string` | HTTP method (`GET`, `POST`, etc.) |
| `Path` | `string` | Request sub-path with `/<AppName>` stripped (e.g., `/ping` or `/`) |
| `Query` | `string` | Raw URL query string (without leading `?`) |
| `Headers` | `http.Header` | Forwarded HTTP request headers (hop-by-hop headers removed by Gara) |
| `Body` | `[]byte` | Raw request body bytes (nil/empty if no body) |

### `gara.ResponseWriter`

`ResponseWriter` provides an `http.ResponseWriter`-style API with built-in streaming support:

- **`Header() http.Header`** — Set response headers before calling `WriteHeader`, `Write`, or `Flush`.
- **`WriteHeader(statusCode int)`** — Sets the HTTP status code (defaults to `200 OK` if omitted). Must be called before the first `Write` or `Flush`.
- **`Write(p []byte) (int, error)`** — Writes response body bytes. Writes smaller than `32 KiB` are buffered until `Flush()` or handler completion; once `Flush()` is called or buffered data reaches `32 KiB`, chunks are sent immediately over the WebSocket.
- **`Flush() error`** — Sends response headers (if not already sent), flushes buffered bytes immediately, and switches the writer into streaming mode.
- **`WriteStream(r io.Reader, chunkSize int) (int64, error)`** — Streams data from an `io.Reader` in chunks of `chunkSize` bytes (defaults to `32 KiB` if `<= 0`).
- **`WriteError(statusCode int, msg string)`** — Sends an error status/message and terminates the response stream.

## JWT Validation & In-Memory Token Caching

### Automatic Request Validation & `/__logout`

Set both `Config.AuthID` and `Config.SecretText` to enable built-in JWT validation and in-memory token caching on incoming tunneled requests:

- When a request includes an `Authorization` header (either `Bearer <token>` or raw `<token>`), the client first checks its thread-safe in-memory token cache (verifying the cached token's `exp` timestamp against the current time).
- On a cache hit that has not expired, the request proceeds directly to your `Handler` without recomputing the HMAC signature.
- If a cached token has expired, it is evicted immediately and the client rejects the request with `401 Unauthorized`.
- On a cache miss, the client validates the token via `ValidateJWT` (using `Config.AuthID`, `req.StartTS`, and `Config.SecretText`). Valid tokens are cached along with their expiration time; invalid or expired tokens are rejected with `401 Unauthorized`.
- When a special `/__logout` request arrives, the client extracts the token from the `Authorization` header, removes it from the in-memory cache, and responds `200 OK` without invoking your `Handler`.

You can also invoke the client's shared cache directly with `client.ValidateToken(id, timestamp, secret, token)` and `client.InvalidateToken(token)`.

### Direct `ValidateJWT` Usage

Use `gara.ValidateJWT` directly to validate compact HMAC-signed JWTs (`HS256`, `HS384`, or `HS512`) whose signing key is constructed by concatenating `id + strconv.FormatInt(timestamp, 10) + secret`:

```go
valid, err := gara.ValidateJWT(req.AppID, req.StartTS, "my-secret-text", token)
if !valid {
	if errors.Is(err, gara.ErrJWTExpired) {
		w.WriteError(http.StatusUnauthorized, "token expired")
		return
	}
	w.WriteError(http.StatusUnauthorized, "invalid token")
	return
}
```

`ValidateJWT` verifies:
- Required inputs (`id`, `secret`, `token`) and 3-part compact JWS structure.
- Header `alg` against the explicit HMAC whitelist (`HS256`, `HS384`, `HS512`).
- Constant-time HMAC signature match using `id + strconv.FormatInt(timestamp, 10) + secret` before parsing claims.
- Required `exp` claim (Unix seconds; must be strictly in the future relative to `time.Now()`) and optional `nbf` claim (must be at or before `time.Now()`).

Exported sentinel errors for `errors.Is`: `gara.ErrJWTInvalid`, `gara.ErrJWTInvalidSignature`, `gara.ErrJWTExpired`, and `gara.ErrJWTNotValidYet`.

## Configuration Reference

Pass a `gara.Config` struct to `gara.New(cfg)`:

| Field | Required | Default | Description |
| --- | --- | --- | --- |
| `ServerWSURL` | Yes | — | Base WebSocket URL of the Gara internal server (e.g. `ws://localhost:11806` or `wss://gara.internal:9443`) |
| `AppName` | Yes | — | Application route name started at `/__start/<AppName>` |
| `AppID` | No | `""` | Optional UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) sent as the `app_id` header during WebSocket start; validated by `gara.New` |
| `Handler` | Yes | — | Request handler function invoked for each tunneled HTTP request |
| `Headers` | No | `nil` | Optional HTTP headers sent during the WebSocket start handshake (e.g. auth tokens) |
| `TLSClientConfig` | No | `MinVersion: TLS 1.2` | Custom TLS configuration when connecting via `wss://` |
| `ReconnectBase` | No | `500ms` | Initial delay before reconnecting after a disconnect |
| `ReconnectMax` | No | `15s` | Maximum exponential backoff delay between reconnect attempts |
| `WriteTimeout` | No | `15s` | Write deadline applied to outgoing WebSocket frames |
| `ReadDeadline` | No | `90s` | Read deadline for incoming WebSocket frames (refreshed on messages, ping frames, and pong frames) |
| `PingInterval` | No | `30s` (or `ReadDeadline / 3` if smaller) | Interval between client-initiated WebSocket keep-alive ping frames (must be less than `ReadDeadline` when set) |
| `AuthID` | No | `""` | Optional auth ID paired with `SecretText` to enable automatic incoming `Authorization` JWT validation and in-memory caching |
| `SecretText` | No | `""` | Optional secret text paired with `AuthID` to enable automatic incoming `Authorization` JWT validation and in-memory caching (enabled only when both `AuthID` and `SecretText` are set) |

## Scaling, Reconnection, and Shutdown

- **Horizontal scaling:** Multiple processes (or multiple `gara.Client` instances) can start with the same `AppName`. The Gara server distributes requests across active WebSocket workers in round-robin order.
- **Persistent keep-alive:** The client sends periodic WebSocket `Ping` frames (every `PingInterval`, defaulting to `30s` or `ReadDeadline / 3` if smaller) and refreshes `ReadDeadline` on incoming messages, `Ping`, and `Pong` frames so idle web applications stay connected indefinitely without timing out.
- **Automatic reconnection:** `client.Run(ctx)` stays connected and automatically retries with exponential backoff (`ReconnectBase` up to `ReconnectMax`, resetting to `ReconnectBase` after a healthy session) if the Gara server restarts or the network drops.
- **Graceful shutdown:** Cancel the `context.Context` passed to `client.Run(ctx)`. The client sends a WebSocket `CloseGoingAway` control frame, waits for in-flight request handlers to finish, and returns `ctx.Err()`.

## Running the Integration Tests

The `tests/` directory contains WebSocket integration tests that connect directly to a live Gara server. **The Gara server must be running**; if it is not reachable, the tests fail immediately.

```powershell
# Run against the default ws://localhost:11806 server
go test -v -count=1 ./tests/...
```

Optional environment variables for overriding the test target:

| Environment Variable | Default | Description |
| --- | --- | --- |
| `GARA_WS_URL` | `ws://localhost:11806` | WebSocket base URL of the running Gara server (`ws://` or `wss://`) |
| `GARA_START_PATH` | `/__start` | WebSocket start path prefix |
| `GARA_INSECURE_TLS` | `false` | Set to `true` or `1` to skip TLS verification for self-signed `wss://` certs |
| `GARA_DIAL_TIMEOUT` | `3s` | Connection timeout for server reachability and handshake checks |
