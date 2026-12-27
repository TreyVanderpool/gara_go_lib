package gara

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrJWTInvalid indicates that the JWT or its required validation inputs are
	// malformed, missing required claims, or specify an unsupported algorithm.
	ErrJWTInvalid = errors.New("gara: invalid jwt")

	// ErrJWTInvalidSignature indicates that the JWT HMAC signature does not match
	// the expected signature for the provided key.
	ErrJWTInvalidSignature = errors.New("gara: invalid jwt signature")

	// ErrJWTExpired indicates that the JWT exp claim is at or before the current time.
	ErrJWTExpired = errors.New("gara: jwt expired")

	// ErrJWTNotValidYet indicates that the JWT nbf claim is after the current time.
	ErrJWTNotValidYet = errors.New("gara: jwt not valid yet")
)

type jwtHeader struct {
	Alg string `json:"alg"`
}

type jwtClaims struct {
	Exp *float64 `json:"exp"`
	Nbf *float64 `json:"nbf"`
}

// ValidateJWT validates a compact JWT signed with an HMAC key constructed from
// id + strconv.FormatInt(timestamp, 10) + secret. It verifies the token format,
// HMAC signature (HS256, HS384, or HS512), required exp claim, and optional nbf
// claim against the current time.
func ValidateJWT(id string, timestamp int64, secret, token string) (bool, error) {
	return validateJWTAt(id, timestamp, secret, token, time.Now())
}

func validateJWTAt(id string, timestamp int64, secret, token string, now time.Time) (bool, error) {
	_, ok, err := validateJWTWithExpAt(id, timestamp, secret, token, now)
	return ok, err
}

func validateJWTWithExpAt(id string, timestamp int64, secret, token string, now time.Time) (time.Time, bool, error) {
	if id == "" {
		return time.Time{}, false, fmt.Errorf("%w: id is required", ErrJWTInvalid)
	}
	if secret == "" {
		return time.Time{}, false, fmt.Errorf("%w: secret is required", ErrJWTInvalid)
	}
	if token == "" {
		return time.Time{}, false, fmt.Errorf("%w: token is required", ErrJWTInvalid)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return time.Time{}, false, fmt.Errorf("%w: malformed compact JWS", ErrJWTInvalid)
	}

	headerBytes, err := decodeBase64URL(parts[0])
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid header encoding: %v", ErrJWTInvalid, err)
	}
	trimmedHeader := bytes.TrimSpace(headerBytes)
	if len(trimmedHeader) == 0 || trimmedHeader[0] != '{' {
		return time.Time{}, false, fmt.Errorf("%w: header must be a JSON object", ErrJWTInvalid)
	}

	var header jwtHeader
	if err := json.Unmarshal(trimmedHeader, &header); err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid header: %v", ErrJWTInvalid, err)
	}

	hashFn, ok := jwtHMACHash(header.Alg)
	if !ok {
		return time.Time{}, false, fmt.Errorf("%w: unsupported algorithm %q", ErrJWTInvalid, header.Alg)
	}

	sigBytes, err := decodeBase64URL(parts[2])
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid signature encoding: %v", ErrJWTInvalid, err)
	}

	key := []byte(id + strconv.FormatInt(timestamp, 10) + secret)
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(hashFn, key)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expectedSig) {
		return time.Time{}, false, ErrJWTInvalidSignature
	}

	payloadBytes, err := decodeBase64URL(parts[1])
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid payload encoding: %v", ErrJWTInvalid, err)
	}
	trimmedPayload := bytes.TrimSpace(payloadBytes)
	if len(trimmedPayload) == 0 || trimmedPayload[0] != '{' {
		return time.Time{}, false, fmt.Errorf("%w: payload must be a JSON object", ErrJWTInvalid)
	}

	var claims jwtClaims
	if err := json.Unmarshal(trimmedPayload, &claims); err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid payload: %v", ErrJWTInvalid, err)
	}
	if claims.Exp == nil {
		return time.Time{}, false, fmt.Errorf("%w: missing exp claim", ErrJWTInvalid)
	}

	expTime, ok := numericDateToTime(*claims.Exp)
	if !ok {
		return time.Time{}, false, fmt.Errorf("%w: invalid exp claim", ErrJWTInvalid)
	}

	var nbfTime time.Time
	hasNbf := claims.Nbf != nil
	if hasNbf {
		nbfTime, ok = numericDateToTime(*claims.Nbf)
		if !ok {
			return time.Time{}, false, fmt.Errorf("%w: invalid nbf claim", ErrJWTInvalid)
		}
	}

	// RFC 7519 Section 4.1.4: current date/time MUST be before exp.
	if !now.Before(expTime) {
		return time.Time{}, false, ErrJWTExpired
	}
	// RFC 7519 Section 4.1.5: current date/time MUST be after or equal to nbf.
	if hasNbf && now.Before(nbfTime) {
		return time.Time{}, false, ErrJWTNotValidYet
	}

	return expTime, true, nil
}

func jwtHMACHash(alg string) (func() hash.Hash, bool) {
	switch alg {
	case "HS256":
		return sha256.New, true
	case "HS384":
		return sha512.New384, true
	case "HS512":
		return sha512.New, true
	default:
		return nil, false
	}
}

func decodeBase64URL(segment string) ([]byte, error) {
	if strings.ContainsAny(segment, "\r\n") {
		return nil, errors.New("unexpected newline in base64url segment")
	}
	return base64.RawURLEncoding.DecodeString(segment)
}

func numericDateToTime(v float64) (time.Time, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return time.Time{}, false
	}
	sec, frac := math.Modf(v)
	const maxSafeUnixSec = 9e18
	if sec < -maxSafeUnixSec || sec > maxSafeUnixSec {
		return time.Time{}, false
	}
	nsec := int64(math.Round(frac * 1e9))
	return time.Unix(int64(sec), nsec), true
}

const defaultJWTCacheSweepInterval = 5 * time.Minute

type tokenCacheStatus int

const (
	tokenCacheMiss tokenCacheStatus = iota
	tokenCacheValid
	tokenCacheExpired
)

type jwtTokenCache struct {
	mu            sync.RWMutex
	entries       map[string]time.Time
	sweepInterval time.Duration
	lastSweep     time.Time
}

func newJWTTokenCache(sweepInterval time.Duration) *jwtTokenCache {
	return &jwtTokenCache{
		entries:       make(map[string]time.Time),
		sweepInterval: sweepInterval,
	}
}

func (c *jwtTokenCache) check(token string, now time.Time) tokenCacheStatus {
	c.mu.RLock()
	exp, ok := c.entries[token]
	c.mu.RUnlock()
	if !ok {
		return tokenCacheMiss
	}
	if now.Before(exp) {
		return tokenCacheValid
	}

	c.mu.Lock()
	if curExp, exists := c.entries[token]; exists && !now.Before(curExp) {
		delete(c.entries, token)
	}
	c.mu.Unlock()
	return tokenCacheExpired
}

func (c *jwtTokenCache) set(token string, exp, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]time.Time)
	}
	if c.sweepInterval > 0 && now.Sub(c.lastSweep) >= c.sweepInterval {
		for k, e := range c.entries {
			if !now.Before(e) {
				delete(c.entries, k)
			}
		}
		c.lastSweep = now
	}
	c.entries[token] = exp
}

func (c *jwtTokenCache) delete(token string) {
	if token == "" {
		return
	}
	c.mu.Lock()
	delete(c.entries, token)
	c.mu.Unlock()
}

func extractAuthToken(headers http.Header) (string, bool) {
	if headers == nil {
		return "", false
	}
	raw := strings.TrimSpace(headers.Get("Authorization"))
	if raw == "" {
		return "", false
	}
	if strings.EqualFold(raw, "bearer") {
		return "", true
	}
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "bearer ") {
		return strings.TrimSpace(raw[7:]), true
	}
	return raw, true
}
