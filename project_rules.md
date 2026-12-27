# Project Rules — `gara_go_lib`

This document defines the architecture, protocol contracts, coding standards, and testing rules for `gara_go_lib`. All contributors and agents must read and follow these rules before planning, implementing, or testing changes.

---

## 1. Project Overview & Scope

- **Module Path**: `github.com/TreyVanderpool/gara_go_lib`
- **Root Package**: `package gara`
- **Go Version**: `1.23.4` (`go.mod`; targets Go `1.23+`)
- **Purpose**: Go client library that connects backend applications to a **Gara** server over its internal WebSocket tunnel endpoint (`/__start/{application_name}`) and handles tunneled HTTP/HTTPS requests with buffered and incremental streaming responses.

### Core Workflow
1. A backend application instantiates `*gara.Client` via `gara.New(cfg)` and runs `client.Run(ctx)`.
2. The client establishes a persistent WebSocket connection to `<ServerWSURL>/__start/<url.PathEscape(AppName)>` (default Gara internal server port: `11806`) and automatically reconnects with exponential backoff on disconnects.
3. The Gara server receives public HTTP/HTTPS requests at `/<AppName>/<path>`, strips the `/<AppName>` prefix, and forwards request metadata (plus optional binary body) over the WebSocket tunnel to an active client worker (round-robin across multiple workers sharing an `AppName`).
4. Each incoming request is dispatched in its own goroutine to `gara.Handler(ctx, req, w)`.
5. The handler writes a buffered or streaming response via `*gara.ResponseWriter`, which sends framed JSON metadata and binary body chunks back over the WebSocket tunnel to Gara.

---

## 2. Repository Structure

| Path | Responsibility |
| --- | --- |
| `gara.go` | Root `package gara` production implementation (public API, WebSocket tunnel client, wire protocol frames, `ResponseWriter`, config validation, request dispatch). May be split into cohesive files within `package gara` as the codebase grows while preserving the root package surface. |
| `jwt.go` | Pure-stdlib JWT validation (`ValidateJWT`, `ErrJWT*` sentinel errors), thread-safe in-memory JWT token cache (`jwtTokenCache`), and `Authorization` token extraction in `package gara`. |
| `gara_test.go` / `jwt_test.go` | In-package unit tests for `package gara` (self-contained using `net/http/httptest` and mock WebSocket endpoints; no live Gara server required). |
| `tests/` | Live WebSocket integration tests (`package tests`) targeting a running Gara server (`go test -v -count=1 ./tests/...`): `helpers_test.go` (shared config, TCP check, WS dial/cleanup, ping/pong, log capture), `gara_client_test.go` (`*gara.Client` lifecycle tests), and `ws_connection_test.go` (raw WS/HTTP handshake and protocol validation tests). |
| `go.mod` / `go.sum` | Go module definition and dependency checksums. |
| `README.md` | Public documentation, Quick Start examples, Configuration Reference, and integration test instructions. |
| `project_rules.md` | Authoritative project rules (this file). |

---

## 3. Dependency Policy

- **Keep dependencies minimal.** Prefer the Go standard library over third-party packages.
- **Current sole external dependency**: `github.com/gorilla/websocket v1.5.3`.
- **Do not introduce new third-party dependencies** (such as UUID packages, logging frameworks, or assertion libraries) unless explicitly approved by the user. For example, UUID format validation (`isValidUUID`) is intentionally implemented using pure Go standard code.
- **Keep `go.mod` and `go.sum` tidy** (`go mod tidy`) whenever imports or dependencies change. Note: `github.com/gorilla/websocket` is a direct dependency and should not carry a stale `// indirect` comment once tidied.

---

## 4. Public API & Backward Compatibility

All exported symbols in `package gara` form the library's public contract. Do not make breaking changes unless explicitly requested by the user.

### Exported Types & Functions
- `IncomingRequest`:
  - Fields: `ID string`, `AppName string`, `AppID string`, `StartTS int64` (Unix nanoseconds from Gara server), `Method string`, `Path string`, `Query string`, `Headers http.Header`, `Body []byte`.
  - Method: `(*IncomingRequest).StartTime() time.Time` — must be nil-safe and return zero `time.Time{}` when `r == nil || r.StartTS <= 0`.
- `Handler`: `func(ctx context.Context, req *IncomingRequest, w *ResponseWriter)`
- `Config`:
  - Required: `ServerWSURL`, `AppName`, `Handler`.
  - Optional: `AppID`, `Headers`, `TLSClientConfig`, `ReconnectBase`, `ReconnectMax`, `WriteTimeout`, `ReadDeadline`, `PingInterval`, `AuthID`, `SecretText`.
- `Client`:
  - `New(cfg Config) (*Client, error)`
  - `(*Client).Run(ctx context.Context) error`
  - `(*Client).ValidateToken(id string, timestamp int64, secret, token string) (bool, error)` — checks the client's in-memory JWT cache (including `exp` expiration check/eviction) before falling back to `ValidateJWT` and caching valid tokens.
  - `(*Client).InvalidateToken(token string)` — removes a token from the client's in-memory JWT cache.
- `ResponseWriter`:
  - `Header() http.Header`
  - `WriteHeader(statusCode int)`
  - `Write(p []byte) (int, error)`
  - `Flush() error`
  - `WriteStream(r io.Reader, chunkSize int) (int64, error)`
  - `WriteError(statusCode int, msg string)`
- JWT Validation:
  - `ValidateJWT(id string, timestamp int64, secret, token string) (bool, error)` — validates compact HMAC JWTs (`HS256`/`HS384`/`HS512`) signed with `id + strconv.FormatInt(timestamp, 10) + secret`, verifying constant-time signature, required `exp`, and optional `nbf` against `time.Now()`.
  - Sentinel errors: `ErrJWTInvalid`, `ErrJWTInvalidSignature`, `ErrJWTExpired`, `ErrJWTNotValidYet`.

### Configuration Validation & Defaults (`gara.New`)
- Reject empty/whitespace-only `ServerWSURL`, empty/whitespace-only `AppName`, or `nil` `Handler`.
- Trim `AppID`. If `Config.AppID` is empty, check `Config.Headers` for `app_id` (supporting both canonical `h.Get("app_id")` and raw key `h["app_id"]`). `Config.AppID` takes precedence over `Config.Headers`.
- When `AppID` is non-empty, validate it strictly against the 36-character hex UUID format (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
- Clone `Config.Headers` inside `New` and before dialing so caller mutations cannot race with or mutate active client state.
- Apply these defaults when unset/non-positive/nil:
  - `ReconnectBase`: `500ms`
  - `ReconnectMax`: `15s`
  - `WriteTimeout`: `15s`
  - `ReadDeadline`: `90s`
  - `PingInterval`: `30s` (capped to `ReadDeadline / 3` when smaller, or `max(ReadDeadline/2, 1ns)` for sub-3ns deadlines; if explicitly set `>= ReadDeadline`, `New` returns an error)
  - `TLSClientConfig`: `&tls.Config{MinVersion: tls.VersionTLS12}`

---

## 5. Gara WebSocket Tunnel Protocol Contract

Changes to wire framing, handshake behavior, or header conventions must remain strictly compatible with the Gara server.

### Connection & Handshake
- **Target URL**: `<ServerWSURL>/__start/<url.PathEscape(AppName)>` with trailing slashes normalized on the base URL and path before appending `/__start/...`.
- **`app_id` Handshake Header**: When `AppID` is configured, remove both canonical (`headers.Del("app_id")`) and raw (`delete(headers, "app_id")`) keys and write the exact lowercase header key `headers["app_id"] = []string{c.cfg.AppID}`.
- **Dialer**: Use a `10s` `HandshakeTimeout` and `cfg.TLSClientConfig`. When dialing fails with an HTTP response, include the HTTP status code and up to 512 bytes of response body in the returned error.
- **Liveness & Deadlines**: Set `ReadDeadline` on connect, refresh it on every incoming WebSocket message, inside `conn.SetPongHandler`, and inside `conn.SetPingHandler` (which also replies with `PongMessage` using `WriteTimeout`, ignoring `websocket.ErrCloseSent`). Run a periodic keep-alive ping ticker at `PingInterval` sending `websocket.PingMessage` via `conn.WriteControl` so idle connections stay alive indefinitely while dead peers are detected and reconnected promptly.
- **Reconnection**: On disconnect while `ctx.Err() == nil`, reconnect with exponential backoff starting at `ReconnectBase`, doubling each attempt up to `ReconnectMax`, resetting to `ReconnectBase` if the previous session stayed connected for at least `ReconnectBase`, and aborting promptly if `ctx.Done()` fires during backoff.
- **Graceful Shutdown**: On `ctx.Done()`, send a WebSocket `CloseMessage` (`websocket.CloseGoingAway`, `2s` control write deadline), close the connection to unblock `ReadMessage`, wait for all active in-flight request handler goroutines via `sync.WaitGroup`, and return `ctx.Err()`.

### Incoming Tunnel Frames (Gara Server -> Client)
- Requests arrive as a `websocket.TextMessage` containing JSON (`tunnelRequestMeta`):
  - Fields: `type`, `id`, `app_name`, `method`, `path`, `query`, `headers`, `has_body`, `app_id` (`omitempty`), `start_ts` (`omitempty`).
  - Only process frames where `type == "http_request"` and `id != ""`. Log invalid JSON and continue without tearing down the session.
- If `has_body == false`: dispatch the request immediately with `Body: nil`.
- If `has_body == true`: hold the metadata and pair it with the immediately following `websocket.BinaryMessage`, copying the payload bytes before dispatching in a new goroutine. Log and ignore unexpected orphan binary frames.
- **Special `/__logout` & Automatic JWT Auth**:
  - Requests with `Path == "/__logout"` are handled internally before invoking `Handler`: extract any `Authorization` token (stripping optional case-insensitive `"Bearer "` prefix), evict it from the client's in-memory JWT cache, and respond `200 OK`.
  - When both `Config.AuthID` (whitespace-trimmed in `New`, arbitrary non-empty string) and `Config.SecretText` are non-empty and an incoming request includes an `Authorization` header, validate the token via `(*Client).ValidateToken` using `Config.AuthID`, `req.StartTS`, and `Config.SecretText`. Reject invalid or expired tokens with `401 Unauthorized` via `rw.WriteError` without calling `Handler`; requests without an `Authorization` header pass through to `Handler`.

### Outgoing Tunnel Frames (Client -> Gara Server)
- Responses use JSON control frames (`tunnelStreamFrame`: `type`, `id`, `status`, `headers`, `has_body`, `error`) paired with optional `websocket.BinaryMessage` frames when a chunk has non-empty bytes (`has_body: true`).
- Frame sequence per request ID:
  1. `http_response_start` — includes HTTP `status` and a deep-copied snapshot of response `headers`.
  2. Zero or more `http_response_chunk` frames — each followed immediately by a binary frame containing the chunk bytes.
  3. Exactly one `http_response_end` frame — includes optional `error` message when sent via `WriteError`; guaranteed on normal handler exit via `defer rw.finish()`.
- **Frame-Pair Atomicity**: Sending a JSON `tunnelStreamFrame` and its paired binary payload **MUST** occur under `wsSession.writeMu` so concurrent handlers never interleave frames on the shared WebSocket connection. Apply `WriteTimeout` via `SetWriteDeadline` before each write.

### `ResponseWriter` Buffering & Streaming Semantics
- Default status code is `200 OK` if `WriteHeader` is not called prior to `Write`, `Flush`, or completion. Subsequent `WriteHeader` calls after start or end are no-ops.
- Buffering threshold is **`32 KiB` (`32 * 1024` bytes)**:
  - Small writes accumulate in `pendingBuf` until `pendingBuf.Len() + len(p) >= 32 KiB`, `Flush()` is called, or the response finishes.
  - Calling `Flush()` sends `http_response_start` (if not started), flushes any buffered bytes immediately, and enables streaming mode (`streamChunk = true`) for subsequent writes.
- `WriteStream(r, chunkSize)` defaults `chunkSize` to `32 KiB` when `chunkSize <= 0`, flushes headers first, and streams chunks until `io.EOF`.
- Writes after the response has ended return an error; repeated `Flush()`, `WriteError()`, or `finish()` calls after end are safe no-ops.
- Always copy header slices and outgoing byte slices before sending so caller buffer reuse cannot cause data races.

### Expected Gara Server Endpoint Behavior (Verified by `tests/ws_connection_test.go`)
- Valid `GET /__start/<app>` WebSocket upgrade returns `101 Switching Protocols`, responds to WebSocket Ping frames with matching Pong payloads, allows multiple concurrent workers for the same app and multiple distinct apps, and keeps the connection alive if response frames for an unknown/synthetic request ID are sent.
- Invalid requests are rejected by the Gara server as follows:
  - Non-WebSocket `GET /__start/<app>` -> `400 Bad Request`
  - `POST /__start/<app>` -> `405 Method Not Allowed`
  - Empty application name `GET /__start/` -> `404 Not Found` or `400 Bad Request`
  - Unknown WebSocket path -> `404 Not Found`
  - Invalid `app_id` handshake header (non-UUID) -> `400 Bad Request`

---

## 6. Concurrency, Error Handling, and Logging

- **Per-Request Concurrency**: Dispatch each incoming request in its own goroutine tracked by the active session's `sync.WaitGroup`. Document and preserve thread-safety expectations for handlers and `ResponseWriter`.
- **Lock Ordering**: Maintain strict lock hierarchy (`ResponseWriter.mu` before `wsSession.writeMu`; never acquire `ResponseWriter.mu` while holding `wsSession.writeMu`) to prevent deadlocks.
- **No Library Panics**: Never panic on malformed wire payloads, network disconnects, or nil/zero inputs where graceful handling is expected.
- **Error Wrapping**: Use `fmt.Errorf("...: %w", err)` when wrapping underlying errors so callers can inspect errors with `errors.Is` and `errors.As` (for example, `errors.Is(err, context.Canceled)`).
- **Logging**: Use standard library `log.Printf` prefixed with `"tunnelclient[%s]: ..."` (app name) for lifecycle and protocol warnings unless a configurable logger is explicitly added to `Config`. Note that `tests/gara_client_test.go` captures stdlib `log` output and asserts the substrings `"tunnelclient[%s]: started at "`, `"tunnelclient[%s]: disconnected"`, and `"app_id=%s"`; keep those tests in sync if lifecycle log messages change.

---

## 7. Coding Standards & Formatting

- All Go source and test files must be formatted with `gofmt` and pass `go vet ./...` and `go build ./...`.
- Use standard LF (`\n`) line endings and a single trailing newline at EOF for new and modified files.
- Provide clear Go doc comments on all exported types, functions, methods, and constants starting with the identifier name.
- Keep wire-protocol structs (`tunnelRequestMeta`, `tunnelStreamFrame`) and internal session helpers unexported unless explicitly needed in the public API.
- Update `README.md` whenever exported APIs, `Config` fields/defaults, wire behavior, or integration test environment variables change.

---

## 8. Testing & Verification Rules

### Unit Tests (Root Package — No Live Server Required)
- Live in root `*_test.go` files (e.g., `gara_test.go`).
- Must be fast, deterministic, and completely offline using `net/http/httptest` and `github.com/gorilla/websocket` (`Upgrader`).
- Use table-driven tests and Go's standard `testing` package.
- Must cover:
  - `Config` validation, defaults, header cloning, and `AppID` UUID validation/precedence.
  - `IncomingRequest` metadata mapping and `StartTime()` edge cases.
  - WebSocket handshake URL construction, `app_id` header casing, and custom headers.
  - Request dispatch (with and without body, concurrent requests, malformed/orphan frame resilience).
  - `ResponseWriter` buffered responses, `32 KiB` threshold, `Flush()` streaming, `WriteStream`, `WriteError`, and post-close behavior.
  - Reconnect exponential backoff and graceful shutdown on `context.Context` cancellation.
- **Verification command**:
  ```powershell
  go test -race -v -count=1 .
  go vet ./...
  ```

### Integration Tests (`tests/` — Live Gara Server Required)
- Live in `tests/` as external `package tests` (`helpers_test.go`, `gara_client_test.go`, `ws_connection_test.go`) and connect directly to a running Gara server.
- Run with:
  ```powershell
  go test -v -count=1 ./tests/...
  ```
- Must honor these environment variables and defaults (parsed by `loadTestConfig` in `tests/helpers_test.go`):
  - `GARA_WS_URL` (default: `ws://localhost:11806`; validated for `ws://` or `wss://` scheme and non-empty host)
  - `GARA_START_PATH` (default: `/__start`; applies to raw WebSocket/HTTP tests in `ws_connection_test.go` — note that `gara.Client` hardcodes `/__start/`, so `gara_client_test.go` uses `GARA_WS_URL` directly)
  - `GARA_INSECURE_TLS` (default: `false`; accepts `"true"`, `"1"`, or `"yes"`, case-insensitive and whitespace-trimmed, to disable TLS certificate verification for self-signed `wss://` certs)
  - `GARA_DIAL_TIMEOUT` (default: `3s`; must be a positive `time.Duration`)
- Established `package tests` conventions:
  - Begin every test with `loadTestConfig(t)` and `requireServerRunning(t, cfg)` so unreachable servers fail immediately via `t.Fatalf` (never silently skip with `t.Skip`).
  - Use `uniqueAppName(prefix)` for test app names to prevent collisions against a shared live Gara server.
  - Clean up raw WebSocket connections via `t.Cleanup` and `closeWSGracefully` (`CloseGoingAway`, `1s` write deadline).
  - Do **not** call `t.Parallel()` in tests that use `captureStdLog(t)`, because it wraps global `log.SetOutput`.
  - Invoke `verifyPingPong` / `checkPingPong` at most once per `websocket.Conn` before closing (it spawns a reader goroutine calling `conn.ReadMessage()`).

---

## 9. Agent Role & Change Management Rules

- **Production code** (`*.go` excluding `*_test.go`) is implemented and maintained by the `developer` role.
- **Test suites** (`*_test.go` and `tests/`) are designed, maintained, and executed by the `tester` role.
- Every production change must be verified with `go build ./...`, `go vet ./...`, and `go test -race -count=1 .` before completion (plus `./tests/...` when a live Gara server is available or integration behavior is changed).
