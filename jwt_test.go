package gara

import (
	"context"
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
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func testHMACHash(t *testing.T, alg string) func() hash.Hash {
	t.Helper()
	switch alg {
	case "HS256":
		return sha256.New
	case "HS384":
		return sha512.New384
	case "HS512":
		return sha512.New
	default:
		t.Fatalf("unsupported test alg %q", alg)
		return nil
	}
}

func signTestSegments(t *testing.T, alg, headerSeg, payloadSeg, id string, timestamp int64, secret string) string {
	t.Helper()
	key := []byte(id + strconv.FormatInt(timestamp, 10) + secret)
	mac := hmac.New(testHMACHash(t, alg), key)
	mac.Write([]byte(headerSeg + "." + payloadSeg))
	sigSeg := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return headerSeg + "." + payloadSeg + "." + sigSeg
}

func buildTestJWT(t *testing.T, alg string, header, payload any, id string, timestamp int64, secret string) string {
	t.Helper()
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return buildRawTestJWT(t, alg, headerBytes, payloadBytes, id, timestamp, secret)
}

func buildRawTestJWT(t *testing.T, alg string, headerBytes, payloadBytes []byte, id string, timestamp int64, secret string) string {
	t.Helper()
	headerSeg := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadSeg := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return signTestSegments(t, alg, headerSeg, payloadSeg, id, timestamp, secret)
}

func TestValidateJWT_Valid(t *testing.T) {
	now := time.Now()
	futureExp := now.Add(1 * time.Hour).Unix()
	pastNbf := now.Add(-1 * time.Minute).Unix()

	algorithms := []string{"HS256", "HS384", "HS512"}

	for _, alg := range algorithms {
		t.Run("public_"+alg, func(t *testing.T) {
			cases := []struct {
				name      string
				id        string
				timestamp int64
				secret    string
				header    map[string]any
				payload   map[string]any
			}{
				{
					name:      "exp_only_with_typ",
					id:        "req-123",
					timestamp: 1700000000,
					secret:    "top-secret",
					header:    map[string]any{"alg": alg, "typ": "JWT"},
					payload:   map[string]any{"exp": futureExp},
				},
				{
					name:      "exp_and_nbf_omitted_typ",
					id:        "req-456",
					timestamp: 1700000000123,
					secret:    "another-secret",
					header:    map[string]any{"alg": alg},
					payload:   map[string]any{"exp": futureExp, "nbf": pastNbf},
				},
				{
					name:      "extra_custom_claims",
					id:        "req-789",
					timestamp: 1700000000123456789,
					secret:    "secret-with-symbols-!@#",
					header:    map[string]any{"alg": alg, "typ": "JWT", "kid": "key-1"},
					payload: map[string]any{
						"exp":   futureExp,
						"nbf":   pastNbf,
						"sub":   "user-42",
						"iss":   "gara",
						"roles": []string{"admin", "worker"},
						"meta":  map[string]any{"tenant": "acme"},
					},
				},
				{
					name:      "timestamp_zero",
					id:        "req-zero",
					timestamp: 0,
					secret:    "zero-secret",
					header:    map[string]any{"alg": alg},
					payload:   map[string]any{"exp": futureExp},
				},
				{
					name:      "timestamp_negative",
					id:        "req-neg",
					timestamp: -1700000000,
					secret:    "neg-secret",
					header:    map[string]any{"alg": alg, "typ": "JWT"},
					payload:   map[string]any{"exp": futureExp},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					token := buildTestJWT(t, alg, tc.header, tc.payload, tc.id, tc.timestamp, tc.secret)
					ok, err := ValidateJWT(tc.id, tc.timestamp, tc.secret, token)
					if err != nil {
						t.Fatalf("ValidateJWT() unexpected error: %v", err)
					}
					if !ok {
						t.Fatalf("ValidateJWT() = false, want true")
					}
				})
			}
		})
	}

	fixedNow := time.Unix(1700000000, 500_000_000)

	fixedCases := []struct {
		name      string
		alg       string
		id        string
		timestamp int64
		secret    string
		rawHeader []byte
		rawBody   []byte
	}{
		{
			name:      "HS256_fractional_exp_and_nbf",
			alg:       "HS256",
			id:        "app-1",
			timestamp: 1700000000123456789,
			secret:    "s1",
			rawHeader: []byte(`{"alg":"HS256","typ":"JWT"}`),
			rawBody:   []byte(`{"exp":1700000000.75,"nbf":1700000000.25,"sub":"alice"}`),
		},
		{
			name:      "HS384_fractional_exp_only_omitted_typ",
			alg:       "HS384",
			id:        "app-2",
			timestamp: 0,
			secret:    "s2",
			rawHeader: []byte(`{"alg":"HS384"}`),
			rawBody:   []byte(`{"exp":1700000000.75}`),
		},
		{
			name:      "HS512_negative_timestamp_with_whitespace_json",
			alg:       "HS512",
			id:        "app-3",
			timestamp: -42,
			secret:    "s3",
			rawHeader: []byte("  {\"alg\":\"HS512\",\"typ\":\"JWT\"} \n"),
			rawBody:   []byte("\t {\"exp\":1700000001,\"nbf\":1699999999.5,\"custom\":true}  "),
		},
		{
			name:      "HS256_unix_seconds_timestamp",
			alg:       "HS256",
			id:        "app-sec",
			timestamp: 1700000000,
			secret:    "sec-key",
			rawHeader: []byte(`{"alg":"HS256"}`),
			rawBody:   []byte(`{"exp":1700000060}`),
		},
		{
			name:      "HS384_unix_millis_timestamp",
			alg:       "HS384",
			id:        "app-ms",
			timestamp: 1700000000123,
			secret:    "ms-key",
			rawHeader: []byte(`{"alg":"HS384"}`),
			rawBody:   []byte(`{"exp":1700000060}`),
		},
		{
			name:      "HS512_unix_nanos_timestamp",
			alg:       "HS512",
			id:        "app-ns",
			timestamp: 1700000000123456789,
			secret:    "ns-key",
			rawHeader: []byte(`{"alg":"HS512"}`),
			rawBody:   []byte(`{"exp":1700000060,"nbf":1700000000}`),
		},
	}

	for _, tc := range fixedCases {
		t.Run("fixed_"+tc.name, func(t *testing.T) {
			token := buildRawTestJWT(t, tc.alg, tc.rawHeader, tc.rawBody, tc.id, tc.timestamp, tc.secret)
			ok, err := validateJWTAt(tc.id, tc.timestamp, tc.secret, token, fixedNow)
			if err != nil {
				t.Fatalf("validateJWTAt() unexpected error: %v", err)
			}
			if !ok {
				t.Fatalf("validateJWTAt() = false, want true")
			}
		})
	}
}

func TestValidateJWT_InvalidSignature(t *testing.T) {
	const (
		baseID     = "req-sig-test"
		baseTS     = int64(1700000000123456789)
		baseSecret = "super-secret-key"
	)
	fixedNow := time.Unix(1700000000, 0)
	validHeader := map[string]any{"alg": "HS256", "typ": "JWT"}
	validPayload := map[string]any{"exp": 1700003600, "sub": "user-1"}

	validHS256 := buildTestJWT(t, "HS256", validHeader, validPayload, baseID, baseTS, baseSecret)
	validHS384 := buildTestJWT(t, "HS384", map[string]any{"alg": "HS384"}, validPayload, baseID, baseTS, baseSecret)
	validHS512 := buildTestJWT(t, "HS512", map[string]any{"alg": "HS512"}, validPayload, baseID, baseTS, baseSecret)

	// Build tampered variants from valid HS256 token segments.
	headerSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1700003600,"sub":"user-1"}`))
	validSigned := signTestSegments(t, "HS256", headerSeg, payloadSeg, baseID, baseTS, baseSecret)
	origSigSeg := validSigned[len(headerSeg)+1+len(payloadSeg)+1:]

	tamperedHeaderSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"x"}`))
	tamperedPayloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1700003600,"sub":"admin"}`))

	origSigBytes, err := base64.RawURLEncoding.DecodeString(origSigSeg)
	if err != nil {
		t.Fatalf("decode orig sig: %v", err)
	}
	flippedSigBytes := append([]byte(nil), origSigBytes...)
	flippedSigBytes[0] ^= 0x01
	flippedSigSeg := base64.RawURLEncoding.EncodeToString(flippedSigBytes)

	shortSigSeg := base64.RawURLEncoding.EncodeToString(origSigBytes[:4])
	singleByteSigSeg := base64.RawURLEncoding.EncodeToString([]byte{0x00})

	// Algorithm mismatch: header claims HS384, signature computed with HS256.
	algMismatchHeaderSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS384"}`))
	algMismatchToken := signTestSegments(t, "HS256", algMismatchHeaderSeg, payloadSeg, baseID, baseTS, baseSecret)

	// Signature-before-payload ordering cases: invalid signature paired with bad/expired payloads.
	nonJSONPayloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`not-json-at-all`))
	nonObjectPayloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`[1,2,3]`))
	expiredPayloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1000}`))
	notYetPayloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1700003600,"nbf":1700001000}`))
	missingExpPayloadSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"no-exp"}`))

	cases := []struct {
		name      string
		id        string
		timestamp int64
		secret    string
		token     string
	}{
		{
			name:      "wrong_id_HS256",
			id:        "wrong-id",
			timestamp: baseTS,
			secret:    baseSecret,
			token:     validHS256,
		},
		{
			name:      "wrong_id_HS384",
			id:        "wrong-id",
			timestamp: baseTS,
			secret:    baseSecret,
			token:     validHS384,
		},
		{
			name:      "wrong_id_HS512",
			id:        "wrong-id",
			timestamp: baseTS,
			secret:    baseSecret,
			token:     validHS512,
		},
		{
			name:      "wrong_timestamp_off_by_one",
			id:        baseID,
			timestamp: baseTS + 1,
			secret:    baseSecret,
			token:     validHS256,
		},
		{
			name:      "wrong_timestamp_zero",
			id:        baseID,
			timestamp: 0,
			secret:    baseSecret,
			token:     validHS256,
		},
		{
			name:      "wrong_secret",
			id:        baseID,
			timestamp: baseTS,
			secret:    "wrong-secret",
			token:     validHS256,
		},
		{
			name:      "tampered_header",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     tamperedHeaderSeg + "." + payloadSeg + "." + origSigSeg,
		},
		{
			name:      "tampered_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + tamperedPayloadSeg + "." + origSigSeg,
		},
		{
			name:      "tampered_signature_bit_flip",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + payloadSeg + "." + flippedSigSeg,
		},
		{
			name:      "short_signature_4_bytes",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + payloadSeg + "." + shortSigSeg,
		},
		{
			name:      "short_signature_1_byte",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + payloadSeg + "." + singleByteSigSeg,
		},
		{
			name:      "algorithm_mismatch_header_vs_signature",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     algMismatchToken,
		},
		{
			name:      "order_invalid_sig_with_invalid_base64_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + ".!!!not-base64!!!." + origSigSeg,
		},
		{
			name:      "order_invalid_sig_with_non_json_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + nonJSONPayloadSeg + "." + origSigSeg,
		},
		{
			name:      "order_invalid_sig_with_non_object_json_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + nonObjectPayloadSeg + "." + origSigSeg,
		},
		{
			name:      "order_invalid_sig_with_missing_exp_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + missingExpPayloadSeg + "." + origSigSeg,
		},
		{
			name:      "order_invalid_sig_with_expired_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + expiredPayloadSeg + "." + origSigSeg,
		},
		{
			name:      "order_invalid_sig_with_future_nbf_payload",
			id:        baseID,
			timestamp: baseTS,
			secret:    baseSecret,
			token:     headerSeg + "." + notYetPayloadSeg + "." + origSigSeg,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := validateJWTAt(tc.id, tc.timestamp, tc.secret, tc.token, fixedNow)
			if ok {
				t.Fatalf("validateJWTAt() = true, want false")
			}
			if !errors.Is(err, ErrJWTInvalidSignature) {
				t.Fatalf("validateJWTAt() error = %v, want errors.Is(_, ErrJWTInvalidSignature)", err)
			}
		})
	}
}

func TestValidateJWT_TimeBoundaries(t *testing.T) {
	const (
		id     = "req-time"
		ts     = int64(1700000000)
		secret = "time-secret"
	)

	cases := []struct {
		name    string
		payload map[string]any
		now     time.Time
		wantOK  bool
		wantErr error
	}{
		{
			name:    "now_equals_exp",
			payload: map[string]any{"exp": 1700000100},
			now:     time.Unix(1700000100, 0),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "now_after_exp_by_1ns",
			payload: map[string]any{"exp": 1700000100},
			now:     time.Unix(1700000100, 1),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "now_after_exp_by_10s",
			payload: map[string]any{"exp": 1700000100},
			now:     time.Unix(1700000110, 0),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "now_before_exp_by_1ns",
			payload: map[string]any{"exp": 1700000100},
			now:     time.Unix(1700000100, 0).Add(-time.Nanosecond),
			wantOK:  true,
			wantErr: nil,
		},
		{
			name:    "now_equals_nbf",
			payload: map[string]any{"exp": 1700000200, "nbf": 1700000100},
			now:     time.Unix(1700000100, 0),
			wantOK:  true,
			wantErr: nil,
		},
		{
			name:    "now_before_nbf_by_1ns",
			payload: map[string]any{"exp": 1700000200, "nbf": 1700000100},
			now:     time.Unix(1700000100, 0).Add(-time.Nanosecond),
			wantOK:  false,
			wantErr: ErrJWTNotValidYet,
		},
		{
			name:    "now_between_nbf_and_exp",
			payload: map[string]any{"exp": 1700000200, "nbf": 1700000100},
			now:     time.Unix(1700000150, 0),
			wantOK:  true,
			wantErr: nil,
		},
		{
			name:    "expired_and_future_nbf_returns_expired",
			payload: map[string]any{"exp": 1700000100, "nbf": 1700000200},
			now:     time.Unix(1700000150, 0),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "expired_at_boundary_and_future_nbf_returns_expired",
			payload: map[string]any{"exp": 1700000100, "nbf": 1700000200},
			now:     time.Unix(1700000100, 0),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "fractional_exp_minus_1ns_valid",
			payload: map[string]any{"exp": 1700000100.5},
			now:     time.Unix(1700000100, 500_000_000-1),
			wantOK:  true,
			wantErr: nil,
		},
		{
			name:    "fractional_exp_exact_expired",
			payload: map[string]any{"exp": 1700000100.5},
			now:     time.Unix(1700000100, 500_000_000),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "fractional_nbf_minus_1ns_not_valid_yet",
			payload: map[string]any{"exp": 1700000100.75, "nbf": 1700000100.25},
			now:     time.Unix(1700000100, 250_000_000-1),
			wantOK:  false,
			wantErr: ErrJWTNotValidYet,
		},
		{
			name:    "fractional_nbf_exact_valid",
			payload: map[string]any{"exp": 1700000100.75, "nbf": 1700000100.25},
			now:     time.Unix(1700000100, 250_000_000),
			wantOK:  true,
			wantErr: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, tc.payload, id, ts, secret)
			ok, err := validateJWTAt(id, ts, secret, token, tc.now)
			if ok != tc.wantOK {
				t.Fatalf("validateJWTAt() ok = %v, want %v (err=%v)", ok, tc.wantOK, err)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("validateJWTAt() unexpected error: %v", err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("validateJWTAt() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}

	t.Run("public_ValidateJWT_expired", func(t *testing.T) {
		expired := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": time.Now().Add(-1 * time.Minute).Unix(),
		}, id, ts, secret)
		ok, err := ValidateJWT(id, ts, secret, expired)
		if ok || !errors.Is(err, ErrJWTExpired) {
			t.Fatalf("ValidateJWT() = (%v, %v), want (false, ErrJWTExpired)", ok, err)
		}
	})

	t.Run("public_ValidateJWT_not_valid_yet", func(t *testing.T) {
		notYet := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": time.Now().Add(2 * time.Hour).Unix(),
			"nbf": time.Now().Add(1 * time.Hour).Unix(),
		}, id, ts, secret)
		ok, err := ValidateJWT(id, ts, secret, notYet)
		if ok || !errors.Is(err, ErrJWTNotValidYet) {
			t.Fatalf("ValidateJWT() = (%v, %v), want (false, ErrJWTNotValidYet)", ok, err)
		}
	})
}

func TestValidateJWT_MalformedAndInvalidInputs(t *testing.T) {
	const (
		id     = "req-invalid"
		ts     = int64(1700000000)
		secret = "invalid-secret"
	)
	fixedNow := time.Unix(1700000000, 0)

	validHeaderBytes := []byte(`{"alg":"HS256"}`)
	validPayloadBytes := []byte(`{"exp":1700003600}`)
	validHeaderSeg := base64.RawURLEncoding.EncodeToString(validHeaderBytes)
	validPayloadSeg := base64.RawURLEncoding.EncodeToString(validPayloadBytes)
	validToken := buildRawTestJWT(t, "HS256", validHeaderBytes, validPayloadBytes, id, ts, secret)
	validSigSeg := validToken[len(validHeaderSeg)+1+len(validPayloadSeg)+1:]

	// Padded base64 segments (using URLEncoding with '=' padding).
	paddedHeaderSeg := base64.URLEncoding.EncodeToString([]byte(`{"alg":"HS256"} `)) // len 16 -> ends with "=="
	paddedPayloadSeg := base64.URLEncoding.EncodeToString([]byte(`{"exp":1700003600}  `))
	paddedPayloadSigned := signTestSegments(t, "HS256", validHeaderSeg, paddedPayloadSeg, id, ts, secret)
	paddedSigSeg := base64.URLEncoding.EncodeToString([]byte("short"))

	// Embedded CR/LF in base64url segments.
	headerWithLF := validHeaderSeg[:4] + "\n" + validHeaderSeg[4:]
	headerWithCR := validHeaderSeg[:4] + "\r" + validHeaderSeg[4:]
	payloadWithLF := validPayloadSeg[:4] + "\n" + validPayloadSeg[4:]
	payloadWithCR := validPayloadSeg[:4] + "\r" + validPayloadSeg[4:]
	payloadWithLFSigned := signTestSegments(t, "HS256", validHeaderSeg, payloadWithLF, id, ts, secret)
	payloadWithCRSigned := signTestSegments(t, "HS256", validHeaderSeg, payloadWithCR, id, ts, secret)
	sigWithLF := validSigSeg[:4] + "\n" + validSigSeg[4:]
	sigWithCR := validSigSeg[:4] + "\r" + validSigSeg[4:]

	// Invalid base64url payload that is validly signed over the raw segment text.
	invalidBase64PayloadSigned := signTestSegments(t, "HS256", validHeaderSeg, "!!!not-base64!!!", id, ts, secret)

	// Helper to build a token with arbitrary header JSON and dummy signature (fails before sig check).
	headerOnlyToken := func(rawHeader []byte) string {
		return base64.RawURLEncoding.EncodeToString(rawHeader) + "." + validPayloadSeg + "." + validSigSeg
	}

	// Helper to build a validly signed HS256 token with arbitrary raw payload bytes.
	signedPayloadToken := func(rawPayload []byte) string {
		return buildRawTestJWT(t, "HS256", validHeaderBytes, rawPayload, id, ts, secret)
	}

	cases := []struct {
		name      string
		id        string
		timestamp int64
		secret    string
		token     string
	}{
		// Missing required arguments
		{name: "empty_id", id: "", timestamp: ts, secret: secret, token: validToken},
		{name: "empty_secret", id: id, timestamp: ts, secret: "", token: validToken},
		{name: "empty_token", id: id, timestamp: ts, secret: secret, token: ""},

		// Wrong number of dot-separated parts and empty parts
		{name: "one_part", id: id, timestamp: ts, secret: secret, token: "onlyonepart"},
		{name: "two_parts", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + "." + validPayloadSeg},
		{name: "four_parts", id: id, timestamp: ts, secret: secret, token: validToken + ".extra"},
		{name: "all_empty_parts", id: id, timestamp: ts, secret: secret, token: ".."},
		{name: "empty_header_part", id: id, timestamp: ts, secret: secret, token: "." + validPayloadSeg + "." + validSigSeg},
		{name: "empty_payload_part", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + ".." + validSigSeg},
		{name: "empty_signature_part", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + "." + validPayloadSeg + "."},

		// Base64url encoding errors, padding, and CR/LF
		{name: "invalid_base64_header", id: id, timestamp: ts, secret: secret, token: "!!!." + validPayloadSeg + "." + validSigSeg},
		{name: "invalid_base64_signature", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + "." + validPayloadSeg + ".!!!"},
		{name: "invalid_base64_payload_signed", id: id, timestamp: ts, secret: secret, token: invalidBase64PayloadSigned},
		{name: "padded_base64_header", id: id, timestamp: ts, secret: secret, token: paddedHeaderSeg + "." + validPayloadSeg + "." + validSigSeg},
		{name: "padded_base64_payload_signed", id: id, timestamp: ts, secret: secret, token: paddedPayloadSigned},
		{name: "padded_base64_signature", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + "." + validPayloadSeg + "." + paddedSigSeg},
		{name: "header_embedded_lf", id: id, timestamp: ts, secret: secret, token: headerWithLF + "." + validPayloadSeg + "." + validSigSeg},
		{name: "header_embedded_cr", id: id, timestamp: ts, secret: secret, token: headerWithCR + "." + validPayloadSeg + "." + validSigSeg},
		{name: "payload_embedded_lf_signed", id: id, timestamp: ts, secret: secret, token: payloadWithLFSigned},
		{name: "payload_embedded_cr_signed", id: id, timestamp: ts, secret: secret, token: payloadWithCRSigned},
		{name: "signature_embedded_lf", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + "." + validPayloadSeg + "." + sigWithLF},
		{name: "signature_embedded_cr", id: id, timestamp: ts, secret: secret, token: validHeaderSeg + "." + validPayloadSeg + "." + sigWithCR},

		// Non-object JSON or malformed JSON in header
		{name: "header_json_null", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`null`))},
		{name: "header_json_array", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`["HS256"]`))},
		{name: "header_json_string", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`"HS256"`))},
		{name: "header_json_number", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`123`))},
		{name: "header_json_whitespace_only", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`   `))},
		{name: "header_malformed_json", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{"alg":"HS256"`))},

		// Unsupported / missing alg
		{name: "alg_missing", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{}`))},
		{name: "alg_empty", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{"alg":""}`))},
		{name: "alg_none", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{"alg":"none"}`))},
		{name: "alg_RS256", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{"alg":"RS256"}`))},
		{name: "alg_lowercase_hs256", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{"alg":"hs256"}`))},
		{name: "alg_non_string", id: id, timestamp: ts, secret: secret, token: headerOnlyToken([]byte(`{"alg":256}`))},

		// Non-object JSON or malformed JSON in validly signed payload
		{name: "payload_json_null", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`null`))},
		{name: "payload_json_array", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`[]`))},
		{name: "payload_json_string", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`"str"`))},
		{name: "payload_json_number", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`123`))},
		{name: "payload_json_whitespace_only", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`   `))},
		{name: "payload_malformed_json", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1700003600`))},

		// Missing or invalid exp / nbf claims in validly signed payload
		{name: "missing_exp_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"sub":"user"}`))},
		{name: "null_exp_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":null}`))},
		{name: "string_exp_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":"1700003600"}`))},
		{name: "bool_exp_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":true}`))},
		{name: "object_exp_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":{}}`))},
		{name: "string_nbf_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1700003600,"nbf":"1700000000"}`))},
		{name: "bool_nbf_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1700003600,"nbf":false}`))},
		{name: "array_nbf_claim", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1700003600,"nbf":[]}`))},

		// Out-of-range numeric dates in validly signed payload
		{name: "exp_out_of_range_positive", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1e20}`))},
		{name: "exp_out_of_range_negative", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":-1e20}`))},
		{name: "nbf_out_of_range_positive", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1700003600,"nbf":1e20}`))},
		{name: "nbf_out_of_range_negative", id: id, timestamp: ts, secret: secret, token: signedPayloadToken([]byte(`{"exp":1700003600,"nbf":-1e20}`))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := validateJWTAt(tc.id, tc.timestamp, tc.secret, tc.token, fixedNow)
			if ok {
				t.Fatalf("validateJWTAt() = true, want false")
			}
			if !errors.Is(err, ErrJWTInvalid) {
				t.Fatalf("validateJWTAt() error = %v, want errors.Is(_, ErrJWTInvalid)", err)
			}
		})
	}
}

func TestNumericDateToTime(t *testing.T) {
	cases := []struct {
		name   string
		input  float64
		want   time.Time
		wantOK bool
	}{
		{
			name:   "zero",
			input:  0,
			want:   time.Unix(0, 0),
			wantOK: true,
		},
		{
			name:   "positive_integer",
			input:  1700000000,
			want:   time.Unix(1700000000, 0),
			wantOK: true,
		},
		{
			name:   "negative_integer",
			input:  -100,
			want:   time.Unix(-100, 0),
			wantOK: true,
		},
		{
			name:   "positive_fractional",
			input:  1700000000.5,
			want:   time.Unix(1700000000, 500_000_000),
			wantOK: true,
		},
		{
			name:   "negative_fractional",
			input:  -1.5,
			want:   time.Unix(-1, -500_000_000),
			wantOK: true,
		},
		{
			name:   "max_safe_boundary",
			input:  9e18,
			want:   time.Unix(9000000000000000000, 0),
			wantOK: true,
		},
		{
			name:   "min_safe_boundary",
			input:  -9e18,
			want:   time.Unix(-9000000000000000000, 0),
			wantOK: true,
		},
		{
			name:   "nan",
			input:  math.NaN(),
			wantOK: false,
		},
		{
			name:   "positive_inf",
			input:  math.Inf(1),
			wantOK: false,
		},
		{
			name:   "negative_inf",
			input:  math.Inf(-1),
			wantOK: false,
		},
		{
			name:   "out_of_range_positive_1e20",
			input:  1e20,
			wantOK: false,
		},
		{
			name:   "out_of_range_negative_1e20",
			input:  -1e20,
			wantOK: false,
		},
		{
			name:   "out_of_range_just_above_max",
			input:  9.1e18,
			wantOK: false,
		},
		{
			name:   "out_of_range_just_below_min",
			input:  -9.1e18,
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := numericDateToTime(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("numericDateToTime(%v) ok = %v, want %v (got=%v)", tc.input, ok, tc.wantOK, got)
			}
			if tc.wantOK {
				if !got.Equal(tc.want) {
					t.Fatalf("numericDateToTime(%v) = %v, want %v", tc.input, got, tc.want)
				}
			} else if !got.IsZero() {
				t.Fatalf("numericDateToTime(%v) returned non-zero time %v on failure", tc.input, got)
			}
		})
	}
}

func TestValidateJWT_Concurrent(t *testing.T) {
	now := time.Now()
	futureExp := now.Add(1 * time.Hour).Unix()
	pastExp := now.Add(-1 * time.Hour).Unix()
	futureNbf := now.Add(30 * time.Minute).Unix()

	type scenario struct {
		name    string
		id      string
		ts      int64
		secret  string
		token   string
		wantOK  bool
		wantErr error
	}

	scenarios := []scenario{
		{
			name:   "valid_HS256",
			id:     "conc-1",
			ts:     1700000000111111111,
			secret: "secret-1",
			token:  buildTestJWT(t, "HS256", map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"exp": futureExp}, "conc-1", 1700000000111111111, "secret-1"),
			wantOK: true,
		},
		{
			name:   "valid_HS384",
			id:     "conc-2",
			ts:     1700000000222222222,
			secret: "secret-2",
			token:  buildTestJWT(t, "HS384", map[string]any{"alg": "HS384"}, map[string]any{"exp": futureExp}, "conc-2", 1700000000222222222, "secret-2"),
			wantOK: true,
		},
		{
			name:   "valid_HS512",
			id:     "conc-3",
			ts:     1700000000333333333,
			secret: "secret-3",
			token:  buildTestJWT(t, "HS512", map[string]any{"alg": "HS512"}, map[string]any{"exp": futureExp}, "conc-3", 1700000000333333333, "secret-3"),
			wantOK: true,
		},
		{
			name:    "invalid_signature",
			id:      "conc-1",
			ts:      1700000000111111111,
			secret:  "wrong-secret",
			token:   buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{"exp": futureExp}, "conc-1", 1700000000111111111, "secret-1"),
			wantOK:  false,
			wantErr: ErrJWTInvalidSignature,
		},
		{
			name:    "expired",
			id:      "conc-4",
			ts:      1700000000,
			secret:  "secret-4",
			token:   buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{"exp": pastExp}, "conc-4", 1700000000, "secret-4"),
			wantOK:  false,
			wantErr: ErrJWTExpired,
		},
		{
			name:    "not_valid_yet",
			id:      "conc-5",
			ts:      1700000000,
			secret:  "secret-5",
			token:   buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{"exp": futureExp, "nbf": futureNbf}, "conc-5", 1700000000, "secret-5"),
			wantOK:  false,
			wantErr: ErrJWTNotValidYet,
		},
		{
			name:    "malformed",
			id:      "conc-6",
			ts:      1700000000,
			secret:  "secret-6",
			token:   "not.a.valid.jwt",
			wantOK:  false,
			wantErr: ErrJWTInvalid,
		},
	}

	const (
		goroutines = 32
		iterations = 100
	)

	errCh := make(chan error, goroutines)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				sc := scenarios[(worker+i)%len(scenarios)]
				ok, err := ValidateJWT(sc.id, sc.ts, sc.secret, sc.token)
				if ok != sc.wantOK {
					errCh <- fmt.Errorf("worker %d iter %d scenario %s: ok = %v, want %v (err=%v)", worker, i, sc.name, ok, sc.wantOK, err)
					return
				}
				if sc.wantErr == nil {
					if err != nil {
						errCh <- fmt.Errorf("worker %d iter %d scenario %s: unexpected err = %v", worker, i, sc.name, err)
						return
					}
				} else if !errors.Is(err, sc.wantErr) {
					errCh <- fmt.Errorf("worker %d iter %d scenario %s: err = %v, want %v", worker, i, sc.name, err, sc.wantErr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
}

func TestExtractAuthToken(t *testing.T) {
	lowerHeader := make(http.Header)
	lowerHeader.Set("authorization", "Bearer lower-header-tok")

	cases := []struct {
		name      string
		headers   http.Header
		wantToken string
		wantOK    bool
	}{
		{
			name:      "nil_header",
			headers:   nil,
			wantToken: "",
			wantOK:    false,
		},
		{
			name:      "missing_authorization",
			headers:   http.Header{"X-Other": {"value"}},
			wantToken: "",
			wantOK:    false,
		},
		{
			name:      "empty_authorization",
			headers:   http.Header{"Authorization": {""}},
			wantToken: "",
			wantOK:    false,
		},
		{
			name:      "whitespace_only",
			headers:   http.Header{"Authorization": {"   \t\n  "}},
			wantToken: "",
			wantOK:    false,
		},
		{
			name:      "bearer_standard",
			headers:   http.Header{"Authorization": {"Bearer tok.abc.123"}},
			wantToken: "tok.abc.123",
			wantOK:    true,
		},
		{
			name:      "bearer_lowercase",
			headers:   http.Header{"Authorization": {"bearer tok.abc.123"}},
			wantToken: "tok.abc.123",
			wantOK:    true,
		},
		{
			name:      "bearer_uppercase_extra_spaces",
			headers:   http.Header{"Authorization": {"BEARER   tok.abc.123  "}},
			wantToken: "tok.abc.123",
			wantOK:    true,
		},
		{
			name:      "bearer_mixed_case_surrounding_spaces",
			headers:   http.Header{"Authorization": {"  BeArEr   tok.abc.123  "}},
			wantToken: "tok.abc.123",
			wantOK:    true,
		},
		{
			name:      "bearer_empty_token_after_prefix",
			headers:   http.Header{"Authorization": {"Bearer   "}},
			wantToken: "",
			wantOK:    true,
		},
		{
			name:      "raw_token_without_prefix",
			headers:   http.Header{"Authorization": {"raw.jwt.token"}},
			wantToken: "raw.jwt.token",
			wantOK:    true,
		},
		{
			name:      "raw_token_with_surrounding_spaces",
			headers:   http.Header{"Authorization": {"  raw.jwt.token  "}},
			wantToken: "raw.jwt.token",
			wantOK:    true,
		},
		{
			name:      "canonicalized_lowercase_header_key",
			headers:   lowerHeader,
			wantToken: "lower-header-tok",
			wantOK:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotToken, gotOK := extractAuthToken(tc.headers)
			if gotOK != tc.wantOK || gotToken != tc.wantToken {
				t.Fatalf("extractAuthToken() = (%q, %v), want (%q, %v)", gotToken, gotOK, tc.wantToken, tc.wantOK)
			}
		})
	}
}

func TestJWTTokenCache_CheckSetDelete(t *testing.T) {
	base := time.Unix(1700000000, 0)
	cache := newJWTTokenCache(5 * time.Minute)

	// Absent token returns miss.
	if got := cache.check("missing", base); got != tokenCacheMiss {
		t.Fatalf("check(missing) = %v, want tokenCacheMiss", got)
	}

	exp := base.Add(10 * time.Minute)
	cache.set("tok-1", exp, base)

	// Valid before exp, including 1ns before exp.
	if got := cache.check("tok-1", base.Add(5*time.Minute)); got != tokenCacheValid {
		t.Fatalf("check(tok-1, +5m) = %v, want tokenCacheValid", got)
	}
	if got := cache.check("tok-1", exp.Add(-time.Nanosecond)); got != tokenCacheValid {
		t.Fatalf("check(tok-1, exp-1ns) = %v, want tokenCacheValid", got)
	}

	// Expired at exact exp boundary and evicted from map.
	if got := cache.check("tok-1", exp); got != tokenCacheExpired {
		t.Fatalf("check(tok-1, exp) = %v, want tokenCacheExpired", got)
	}
	if got := cache.check("tok-1", base); got != tokenCacheMiss {
		t.Fatalf("subsequent check(tok-1) after expiration = %v, want tokenCacheMiss (evicted)", got)
	}

	// Expired after exp boundary and evicted from map.
	cache.set("tok-2", exp, base)
	if got := cache.check("tok-2", exp.Add(time.Second)); got != tokenCacheExpired {
		t.Fatalf("check(tok-2, exp+1s) = %v, want tokenCacheExpired", got)
	}
	if got := cache.check("tok-2", base); got != tokenCacheMiss {
		t.Fatalf("subsequent check(tok-2) after expiration = %v, want tokenCacheMiss (evicted)", got)
	}

	// Explicit delete removes entry; deleting empty or absent keys is safe.
	cache.set("tok-3", exp, base)
	cache.delete("")
	cache.delete("nonexistent")
	if got := cache.check("tok-3", base); got != tokenCacheValid {
		t.Fatalf("check(tok-3) after unrelated deletes = %v, want tokenCacheValid", got)
	}
	cache.delete("tok-3")
	if got := cache.check("tok-3", base); got != tokenCacheMiss {
		t.Fatalf("check(tok-3) after delete = %v, want tokenCacheMiss", got)
	}

	// Zero-value jwtTokenCache initializes lazily on set.
	var zeroCache jwtTokenCache
	zeroCache.delete("any")
	if got := zeroCache.check("any", base); got != tokenCacheMiss {
		t.Fatalf("zeroCache.check(any) = %v, want tokenCacheMiss", got)
	}
	zeroCache.set("tok-z", exp, base)
	if got := zeroCache.check("tok-z", base); got != tokenCacheValid {
		t.Fatalf("zeroCache.check(tok-z) = %v, want tokenCacheValid", got)
	}
}

func TestJWTTokenCache_PeriodicSweep(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	cache := newJWTTokenCache(1 * time.Minute)

	// First set records lastSweep = t0.
	cache.set("expired-early", t0.Add(30*time.Second), t0)
	cache.set("expired-at-sweep", t0.Add(1*time.Minute), t0.Add(10*time.Second))
	cache.set("still-valid", t0.Add(5*time.Minute), t0.Add(20*time.Second))

	// Before sweepInterval elapses, expired entries are not swept on set.
	cache.set("still-valid-2", t0.Add(10*time.Minute), t0.Add(45*time.Second))
	cache.mu.RLock()
	_, earlyStillPresent := cache.entries["expired-early"]
	cache.mu.RUnlock()
	if !earlyStillPresent {
		t.Fatalf("expected expired-early to remain in map before sweepInterval elapses")
	}

	// Once sweepInterval elapses, set sweeps expired entries while retaining valid ones.
	sweepTime := t0.Add(1 * time.Minute)
	cache.set("fresh-trigger", t0.Add(15*time.Minute), sweepTime)

	cache.mu.RLock()
	_, hasEarly := cache.entries["expired-early"]
	_, hasAtSweep := cache.entries["expired-at-sweep"]
	_, hasValid1 := cache.entries["still-valid"]
	_, hasValid2 := cache.entries["still-valid-2"]
	_, hasTrigger := cache.entries["fresh-trigger"]
	cache.mu.RUnlock()

	if hasEarly {
		t.Errorf("expired-early was not swept")
	}
	if hasAtSweep {
		t.Errorf("expired-at-sweep was not swept at exact exp boundary")
	}
	if !hasValid1 || !hasValid2 || !hasTrigger {
		t.Errorf("valid entries were unexpectedly removed: valid1=%v valid2=%v trigger=%v", hasValid1, hasValid2, hasTrigger)
	}

	if got := cache.check("still-valid", sweepTime); got != tokenCacheValid {
		t.Fatalf("check(still-valid) = %v, want tokenCacheValid", got)
	}
	if got := cache.check("fresh-trigger", sweepTime); got != tokenCacheValid {
		t.Fatalf("check(fresh-trigger) = %v, want tokenCacheValid", got)
	}
}

func TestJWTTokenCache_Concurrent(t *testing.T) {
	base := time.Unix(1700000000, 0)
	cache := newJWTTokenCache(10 * time.Millisecond)

	const (
		goroutines = 32
		iterations = 200
	)

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				now := base.Add(time.Duration(i) * time.Millisecond)
				sharedKey := fmt.Sprintf("shared-%d", i%8)
				workerKey := fmt.Sprintf("worker-%d-%d", worker, i%4)

				cache.set(sharedKey, now.Add(5*time.Millisecond), now)
				cache.set(workerKey, now.Add(2*time.Millisecond), now)

				_ = cache.check(sharedKey, now)
				_ = cache.check(sharedKey, now.Add(10*time.Millisecond))
				_ = cache.check(workerKey, now.Add(time.Millisecond))

				if i%3 == 0 {
					cache.delete(sharedKey)
				}
				if i%5 == 0 {
					cache.delete(workerKey)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestClientValidateTokenAndInvalidateToken(t *testing.T) {
	const (
		appID  = "550e8400-e29b-41d4-a716-446655440000"
		ts     = int64(1700000000123456789)
		secret = "client-jwt-secret"
	)

	newTestClient := func(t *testing.T, initialNow time.Time) (*Client, *atomic.Int64) {
		t.Helper()
		c, err := New(Config{
			ServerWSURL: "ws://localhost:11806",
			AppName:     "billing",
			AppID:       appID,
			AuthID:      appID,
			SecretText:  secret,
			Handler:     func(context.Context, *IncomingRequest, *ResponseWriter) {},
		})
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}
		var fakeNow atomic.Int64
		fakeNow.Store(initialNow.UnixNano())
		c.nowFunc = func() time.Time {
			return time.Unix(0, fakeNow.Load())
		}
		return c, &fakeNow
	}

	t.Run("cache_miss_then_hit_then_expire_and_evict", func(t *testing.T) {
		t0 := time.Unix(1700000000, 0)
		exp := t0.Add(10 * time.Minute)
		c, fakeNow := newTestClient(t, t0)

		token := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{
			"exp": exp.Unix(),
		}, appID, ts, secret)

		// Cache miss: validates via ValidateJWT and caches token + exp.
		ok, err := c.ValidateToken(appID, ts, secret, token)
		if !ok || err != nil {
			t.Fatalf("first ValidateToken() = (%v, %v), want (true, nil)", ok, err)
		}

		// Cache hit: passing mismatched id, timestamp, and secret still succeeds without re-running HMAC.
		ok, err = c.ValidateToken("other-app-id", ts+42, "wrong-secret", token)
		if !ok || err != nil {
			t.Fatalf("cached ValidateToken() with different key = (%v, %v), want (true, nil)", ok, err)
		}

		// Still valid 1ns before exp.
		fakeNow.Store(exp.Add(-time.Nanosecond).UnixNano())
		ok, err = c.ValidateToken("other-app-id", ts+42, "wrong-secret", token)
		if !ok || err != nil {
			t.Fatalf("cached ValidateToken() at exp-1ns = (%v, %v), want (true, nil)", ok, err)
		}

		// Advancing clock to now == exp returns ErrJWTExpired and evicts token from cache.
		fakeNow.Store(exp.UnixNano())
		ok, err = c.ValidateToken(appID, ts, secret, token)
		if ok || !errors.Is(err, ErrJWTExpired) {
			t.Fatalf("ValidateToken() at exp = (%v, %v), want (false, ErrJWTExpired)", ok, err)
		}
		if status := c.tokenCache.check(token, t0); status != tokenCacheMiss {
			t.Fatalf("cache status after expiration = %v, want tokenCacheMiss (evicted)", status)
		}
	})

	t.Run("invalid_tokens_are_never_cached", func(t *testing.T) {
		t0 := time.Unix(1700000000, 0)
		c, _ := newTestClient(t, t0)

		badSigToken := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": t0.Add(1 * time.Hour).Unix(),
		}, appID, ts, "other-secret")
		expiredToken := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": t0.Add(-1 * time.Minute).Unix(),
		}, appID, ts, secret)
		notYetToken := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": t0.Add(1 * time.Hour).Unix(),
			"nbf": t0.Add(5 * time.Minute).Unix(),
		}, appID, ts, secret)
		malformedToken := "not.a.valid.jwt"

		cases := []struct {
			name    string
			token   string
			wantErr error
		}{
			{name: "invalid_signature", token: badSigToken, wantErr: ErrJWTInvalidSignature},
			{name: "expired", token: expiredToken, wantErr: ErrJWTExpired},
			{name: "not_valid_yet", token: notYetToken, wantErr: ErrJWTNotValidYet},
			{name: "malformed", token: malformedToken, wantErr: ErrJWTInvalid},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ok, err := c.ValidateToken(appID, ts, secret, tc.token)
				if ok || !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateToken(%s) = (%v, %v), want (false, %v)", tc.name, ok, err, tc.wantErr)
				}
				if status := c.tokenCache.check(tc.token, t0); status != tokenCacheMiss {
					t.Fatalf("invalid token %s was cached (status=%v)", tc.name, status)
				}
			})
		}
	})

	t.Run("invalidate_evicts_and_allows_revalidation", func(t *testing.T) {
		t0 := time.Unix(1700000000, 0)
		c, _ := newTestClient(t, t0)

		token := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": t0.Add(30 * time.Minute).Unix(),
		}, appID, ts, secret)

		if ok, err := c.ValidateToken(appID, ts, secret, token); !ok || err != nil {
			t.Fatalf("initial ValidateToken() = (%v, %v), want (true, nil)", ok, err)
		}

		// Confirm cached via mismatched key.
		if ok, err := c.ValidateToken(appID, ts+1, "wrong-secret", token); !ok || err != nil {
			t.Fatalf("cached ValidateToken() = (%v, %v), want (true, nil)", ok, err)
		}

		// Unrelated invalidations do not affect cached token.
		c.InvalidateToken("")
		c.InvalidateToken("some-other-token")
		if ok, err := c.ValidateToken(appID, ts+1, "wrong-secret", token); !ok || err != nil {
			t.Fatalf("ValidateToken() after unrelated InvalidateToken = (%v, %v), want (true, nil)", ok, err)
		}

		// Evict token; mismatched key must now fail with ErrJWTInvalidSignature.
		c.InvalidateToken(token)
		if ok, err := c.ValidateToken(appID, ts+1, "wrong-secret", token); ok || !errors.Is(err, ErrJWTInvalidSignature) {
			t.Fatalf("ValidateToken() after InvalidateToken with wrong key = (%v, %v), want (false, ErrJWTInvalidSignature)", ok, err)
		}

		// Valid key re-validates and re-caches.
		if ok, err := c.ValidateToken(appID, ts, secret, token); !ok || err != nil {
			t.Fatalf("ValidateToken() revalidation with valid key = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := c.ValidateToken(appID, ts+1, "wrong-secret", token); !ok || err != nil {
			t.Fatalf("ValidateToken() after re-cache with mismatched key = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("nil_and_zero_value_client_safety", func(t *testing.T) {
		liveToken := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
			"exp": time.Now().Add(1 * time.Hour).Unix(),
		}, appID, ts, secret)

		var nilClient *Client
		nilClient.InvalidateToken(liveToken)
		if ok, err := nilClient.ValidateToken(appID, ts, secret, liveToken); !ok || err != nil {
			t.Fatalf("nilClient.ValidateToken(valid) = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := nilClient.ValidateToken(appID, ts, "wrong-secret", liveToken); ok || !errors.Is(err, ErrJWTInvalidSignature) {
			t.Fatalf("nilClient.ValidateToken(wrong) = (%v, %v), want (false, ErrJWTInvalidSignature)", ok, err)
		}

		zeroClient := &Client{}
		zeroClient.InvalidateToken(liveToken)
		if ok, err := zeroClient.ValidateToken(appID, ts, secret, liveToken); !ok || err != nil {
			t.Fatalf("zeroClient.ValidateToken(valid) = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := zeroClient.ValidateToken(appID, ts, "wrong-secret", liveToken); ok || !errors.Is(err, ErrJWTInvalidSignature) {
			t.Fatalf("zeroClient.ValidateToken(wrong) = (%v, %v), want (false, ErrJWTInvalidSignature)", ok, err)
		}
	})
}

type jwtTunnelResponse struct {
	start tunnelStreamFrame
	end   tunnelStreamFrame
	body  []byte
}

type jwtTunnelHarness struct {
	client  *Client
	fakeNow *atomic.Int64
	sendReq func(t *testing.T, meta tunnelRequestMeta) jwtTunnelResponse
}

func startJWTTunnelHarness(t *testing.T, cfg Config, initialNow time.Time) *jwtTunnelHarness {
	t.Helper()

	type reqCommand struct {
		meta   tunnelRequestMeta
		respCh chan jwtTunnelResponse
		errCh  chan error
	}

	cmdCh := make(chan reqCommand)
	connectedCh := make(chan struct{})
	var connectOnce sync.Once

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__start/{application_name}", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		connectOnce.Do(func() { close(connectedCh) })

		for cmd := range cmdCh {
			if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
				cmd.errCh <- err
				return
			}
			if err := conn.WriteJSON(cmd.meta); err != nil {
				cmd.errCh <- err
				return
			}

			var resp jwtTunnelResponse
			var gotStart bool
			var expectBinary bool
			for {
				if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					cmd.errCh <- err
					return
				}
				msgType, payload, err := conn.ReadMessage()
				if err != nil {
					cmd.errCh <- err
					return
				}
				if msgType == websocket.BinaryMessage {
					if expectBinary {
						resp.body = append(resp.body, payload...)
						expectBinary = false
					}
					continue
				}
				if msgType != websocket.TextMessage {
					continue
				}
				var frame tunnelStreamFrame
				if err := json.Unmarshal(payload, &frame); err != nil {
					cmd.errCh <- fmt.Errorf("unmarshal tunnel frame: %w", err)
					return
				}
				switch frame.Type {
				case "http_response_start":
					resp.start = frame
					gotStart = true
				case "http_response_chunk":
					expectBinary = frame.HasBody
				case "http_response_end":
					if !gotStart {
						cmd.errCh <- errors.New("received http_response_end before http_response_start")
						return
					}
					resp.end = frame
					cmd.respCh <- resp
					goto nextCmd
				}
			}
		nextCmd:
		}
	})

	srv := httptest.NewServer(mux)
	cfg.ServerWSURL = "ws" + strings.TrimPrefix(srv.URL, "http")
	if cfg.AppName == "" {
		cfg.AppName = "billing"
	}
	if cfg.ReconnectBase <= 0 {
		cfg.ReconnectBase = 50 * time.Millisecond
	}

	client, err := New(cfg)
	if err != nil {
		srv.Close()
		t.Fatalf("New() failed: %v", err)
	}

	var fakeNow atomic.Int64
	if !initialNow.IsZero() {
		fakeNow.Store(initialNow.UnixNano())
		client.nowFunc = func() time.Time {
			return time.Unix(0, fakeNow.Load())
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- client.Run(ctx)
	}()

	select {
	case <-connectedCh:
	case <-time.After(3 * time.Second):
		cancel()
		srv.Close()
		t.Fatalf("timed out waiting for client WebSocket connection")
	}

	t.Cleanup(func() {
		cancel()
		close(cmdCh)
		select {
		case err := <-runErrCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("client.Run exited with unexpected error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("timed out waiting for client.Run shutdown")
		}
		srv.Close()
	})

	sendReq := func(t *testing.T, meta tunnelRequestMeta) jwtTunnelResponse {
		t.Helper()
		if meta.Type == "" {
			meta.Type = "http_request"
		}
		if meta.AppName == "" {
			meta.AppName = cfg.AppName
		}
		if meta.Method == "" {
			meta.Method = http.MethodGet
		}
		cmd := reqCommand{
			meta:   meta,
			respCh: make(chan jwtTunnelResponse, 1),
			errCh:  make(chan error, 1),
		}
		select {
		case cmdCh <- cmd:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out dispatching test request %q", meta.ID)
		}
		select {
		case resp := <-cmd.respCh:
			return resp
		case err := <-cmd.errCh:
			t.Fatalf("tunnel error for request %q: %v", meta.ID, err)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for response to request %q", meta.ID)
		}
		return jwtTunnelResponse{}
	}

	return &jwtTunnelHarness{
		client:  client,
		fakeNow: &fakeNow,
		sendReq: sendReq,
	}
}

func TestTunnelJWTAuth_CacheHitAndLogout(t *testing.T) {
	const (
		appID  = "550e8400-e29b-41d4-a716-446655440000"
		authID = "billing-auth-id"
		secret = "tunnel-jwt-secret"
		ts1    = int64(1700000000111111111)
		ts2    = int64(1700000000222222222)
	)
	t0 := time.Unix(1700000000, 0)
	token := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{
		"exp": t0.Add(30 * time.Minute).Unix(),
		"sub": "user-1",
	}, authID, ts1, secret)

	var handlerCalls atomic.Int32
	h := startJWTTunnelHarness(t, Config{
		AppName:    "billing",
		AppID:      appID,
		AuthID:     authID,
		SecretText: secret,
		Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
			handlerCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("handled:" + req.ID))
		},
	}, t0)

	// Request 1: validates via ValidateJWT, caches token, invokes Handler.
	resp1 := h.sendReq(t, tunnelRequestMeta{
		ID:      "req-1",
		Path:    "/orders",
		AppID:   appID,
		StartTS: ts1,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if resp1.start.Status != http.StatusOK || resp1.end.Error != "" || string(resp1.body) != "handled:req-1" {
		t.Fatalf("req-1 response = (status=%d, err=%q, body=%q), want (200, \"\", \"handled:req-1\")",
			resp1.start.Status, resp1.end.Error, string(resp1.body))
	}
	if got := handlerCalls.Load(); got != 1 {
		t.Fatalf("handlerCalls after req-1 = %d, want 1", got)
	}

	// Request 2: same token with DIFFERENT StartTS hits cache and reaches Handler without re-validating signature.
	resp2 := h.sendReq(t, tunnelRequestMeta{
		ID:      "req-2",
		Path:    "/orders",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if resp2.start.Status != http.StatusOK || resp2.end.Error != "" || string(resp2.body) != "handled:req-2" {
		t.Fatalf("req-2 response = (status=%d, err=%q, body=%q), want (200, \"\", \"handled:req-2\")",
			resp2.start.Status, resp2.end.Error, string(resp2.body))
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after req-2 = %d, want 2", got)
	}

	// Special /__logout: evicts token from cache, responds 200 OK, does NOT invoke Handler.
	logoutResp := h.sendReq(t, tunnelRequestMeta{
		ID:      "req-logout",
		Method:  http.MethodPost,
		Path:    "/__logout",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if logoutResp.start.Status != http.StatusOK || logoutResp.end.Error != "" {
		t.Fatalf("logout response = (status=%d, err=%q), want (200, \"\")", logoutResp.start.Status, logoutResp.end.Error)
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after /__logout = %d, want 2 (Handler must not be invoked)", got)
	}

	// Request 3: after /__logout, same token with different StartTS misses cache, fails ValidateJWT -> 401 Unauthorized.
	resp3 := h.sendReq(t, tunnelRequestMeta{
		ID:      "req-3",
		Path:    "/orders",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if resp3.start.Status != http.StatusUnauthorized {
		t.Fatalf("req-3 status = %d, want 401", resp3.start.Status)
	}
	if strings.TrimSpace(resp3.end.Error) == "" {
		t.Fatalf("req-3 expected non-empty error frame on 401 response")
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after req-3 = %d, want 2 (Handler must not be invoked)", got)
	}
}

func TestTunnelJWTAuth_LogoutVariants(t *testing.T) {
	const (
		appID  = "550e8400-e29b-41d4-a716-446655440000"
		authID = "logout-variants-auth"
		secret = "logout-variants-secret"
		ts1    = int64(1700000000100000000)
		ts2    = int64(1700000000200000000)
	)
	t0 := time.Unix(1700000000, 0)
	tokRaw := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(30 * time.Minute).Unix(),
		"sub": "raw-user",
	}, authID, ts1, secret)
	tokKeep := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(30 * time.Minute).Unix(),
		"sub": "keep-user",
	}, authID, ts1, secret)

	var handlerCalls atomic.Int32
	h := startJWTTunnelHarness(t, Config{
		AppName:    "billing",
		AppID:      appID,
		AuthID:     authID,
		SecretText: secret,
		Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
			handlerCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		},
	}, t0)

	// Populate cache with both tokens.
	if resp := h.sendReq(t, tunnelRequestMeta{
		ID:      "seed-raw",
		Path:    "/data",
		AppID:   appID,
		StartTS: ts1,
		Headers: map[string][]string{"Authorization": {tokRaw}},
	}); resp.start.Status != http.StatusOK {
		t.Fatalf("seed-raw status = %d, want 200", resp.start.Status)
	}
	if resp := h.sendReq(t, tunnelRequestMeta{
		ID:      "seed-keep",
		Path:    "/data",
		AppID:   appID,
		StartTS: ts1,
		Headers: map[string][]string{"Authorization": {"Bearer " + tokKeep}},
	}); resp.start.Status != http.StatusOK {
		t.Fatalf("seed-keep status = %d, want 200", resp.start.Status)
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after seeding = %d, want 2", got)
	}

	// /__logout with raw token (no Bearer prefix) returns 200 OK without invoking Handler and evicts tokRaw.
	logoutRaw := h.sendReq(t, tunnelRequestMeta{
		ID:      "logout-raw",
		Path:    "/__logout",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {tokRaw}},
	})
	if logoutRaw.start.Status != http.StatusOK || logoutRaw.end.Error != "" {
		t.Fatalf("logout-raw response = (status=%d, err=%q), want (200, \"\")", logoutRaw.start.Status, logoutRaw.end.Error)
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after logout-raw = %d, want 2", got)
	}

	// /__logout with no Authorization header returns 200 OK without invoking Handler.
	logoutNoAuth := h.sendReq(t, tunnelRequestMeta{
		ID:      "logout-no-auth",
		Path:    "/__logout",
		AppID:   appID,
		StartTS: ts2,
	})
	if logoutNoAuth.start.Status != http.StatusOK || logoutNoAuth.end.Error != "" {
		t.Fatalf("logout-no-auth response = (status=%d, err=%q), want (200, \"\")", logoutNoAuth.start.Status, logoutNoAuth.end.Error)
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after logout-no-auth = %d, want 2", got)
	}

	// Verify tokRaw was evicted (fails with different StartTS), while tokKeep is still cached (succeeds with different StartTS).
	afterRaw := h.sendReq(t, tunnelRequestMeta{
		ID:      "check-raw-evicted",
		Path:    "/data",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {tokRaw}},
	})
	if afterRaw.start.Status != http.StatusUnauthorized || strings.TrimSpace(afterRaw.end.Error) == "" {
		t.Fatalf("check-raw-evicted = (status=%d, err=%q), want (401, non-empty)", afterRaw.start.Status, afterRaw.end.Error)
	}

	afterKeep := h.sendReq(t, tunnelRequestMeta{
		ID:      "check-keep-cached",
		Path:    "/data",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {"Bearer " + tokKeep}},
	})
	if afterKeep.start.Status != http.StatusOK || afterKeep.end.Error != "" {
		t.Fatalf("check-keep-cached = (status=%d, err=%q), want (200, \"\")", afterKeep.start.Status, afterKeep.end.Error)
	}
	if got := handlerCalls.Load(); got != 3 {
		t.Fatalf("handlerCalls final = %d, want 3", got)
	}
}

func TestTunnelJWTAuth_CachedTokenExpiration(t *testing.T) {
	const (
		appID  = "550e8400-e29b-41d4-a716-446655440000"
		authID = "exp-tunnel-auth"
		secret = "exp-tunnel-secret"
		ts1    = int64(1700000000100000000)
		ts2    = int64(1700000000200000000)
	)
	t0 := time.Unix(1700000000, 0)
	exp := t0.Add(5 * time.Minute)
	token := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": exp.Unix(),
	}, authID, ts1, secret)

	var handlerCalls atomic.Int32
	h := startJWTTunnelHarness(t, Config{
		AppName:    "billing",
		AppID:      appID,
		AuthID:     authID,
		SecretText: secret,
		Handler: func(_ context.Context, _ *IncomingRequest, w *ResponseWriter) {
			handlerCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		},
	}, t0)

	// Request 1 validates and caches the token.
	resp1 := h.sendReq(t, tunnelRequestMeta{
		ID:      "exp-req-1",
		Path:    "/resource",
		AppID:   appID,
		StartTS: ts1,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if resp1.start.Status != http.StatusOK {
		t.Fatalf("exp-req-1 status = %d, want 200", resp1.start.Status)
	}

	// Request 2 just before exp hits cache (even with different StartTS).
	h.fakeNow.Store(exp.Add(-time.Second).UnixNano())
	resp2 := h.sendReq(t, tunnelRequestMeta{
		ID:      "exp-req-2",
		Path:    "/resource",
		AppID:   appID,
		StartTS: ts2,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if resp2.start.Status != http.StatusOK {
		t.Fatalf("exp-req-2 status = %d, want 200", resp2.start.Status)
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls before expiration = %d, want 2", got)
	}

	// Advance fake clock past exp -> 401 Unauthorized without invoking Handler.
	h.fakeNow.Store(exp.Add(time.Second).UnixNano())
	resp3 := h.sendReq(t, tunnelRequestMeta{
		ID:      "exp-req-3",
		Path:    "/resource",
		AppID:   appID,
		StartTS: ts1,
		Headers: map[string][]string{"Authorization": {"Bearer " + token}},
	})
	if resp3.start.Status != http.StatusUnauthorized {
		t.Fatalf("exp-req-3 status = %d, want 401", resp3.start.Status)
	}
	if strings.TrimSpace(resp3.end.Error) == "" {
		t.Fatalf("exp-req-3 expected non-empty error frame on expired token")
	}
	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls after expiration = %d, want 2 (Handler must not be invoked)", got)
	}
}

func TestTunnelJWTAuth_InvalidAndMalformedTokens(t *testing.T) {
	const (
		appID  = "550e8400-e29b-41d4-a716-446655440000"
		authID = "strict-auth"
		secret = "strict-secret"
		ts     = int64(1700000000100000000)
	)
	t0 := time.Unix(1700000000, 0)
	wrongSigToken := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(1 * time.Hour).Unix(),
	}, authID, ts, "wrong-secret")

	var handlerCalls atomic.Int32
	h := startJWTTunnelHarness(t, Config{
		AppName:    "billing",
		AppID:      appID,
		AuthID:     authID,
		SecretText: secret,
		Handler: func(_ context.Context, _ *IncomingRequest, w *ResponseWriter) {
			handlerCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		},
	}, t0)

	cases := []struct {
		name       string
		authHeader string
	}{
		{name: "invalid_signature", authHeader: "Bearer " + wrongSigToken},
		{name: "malformed_bearer_token", authHeader: "Bearer not-a-jwt"},
		{name: "malformed_raw_token", authHeader: "garbage"},
		{name: "bearer_empty_token", authHeader: "Bearer   "},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.sendReq(t, tunnelRequestMeta{
				ID:      fmt.Sprintf("bad-auth-%d", i),
				Path:    "/protected",
				AppID:   appID,
				StartTS: ts,
				Headers: map[string][]string{"Authorization": {tc.authHeader}},
			})
			if resp.start.Status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.start.Status)
			}
			if strings.TrimSpace(resp.end.Error) == "" {
				t.Fatalf("expected non-empty error frame on 401 response")
			}
		})
	}

	if got := handlerCalls.Load(); got != 0 {
		t.Fatalf("handlerCalls = %d, want 0", got)
	}
}

func TestTunnelJWTAuth_NoAuthHeaderPassesThrough(t *testing.T) {
	const (
		appID  = "550e8400-e29b-41d4-a716-446655440000"
		authID = "passthrough-auth"
		secret = "passthrough-secret"
	)
	t0 := time.Unix(1700000000, 0)

	var handlerCalls atomic.Int32
	h := startJWTTunnelHarness(t, Config{
		AppName:    "billing",
		AppID:      appID,
		AuthID:     authID,
		SecretText: secret,
		Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
			handlerCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("public:" + req.Path))
		},
	}, t0)

	resp1 := h.sendReq(t, tunnelRequestMeta{
		ID:      "no-auth-1",
		Path:    "/health",
		AppID:   appID,
		StartTS: t0.UnixNano(),
	})
	if resp1.start.Status != http.StatusOK || string(resp1.body) != "public:/health" {
		t.Fatalf("no-auth-1 = (status=%d, body=%q), want (200, \"public:/health\")", resp1.start.Status, string(resp1.body))
	}

	resp2 := h.sendReq(t, tunnelRequestMeta{
		ID:      "whitespace-auth-2",
		Path:    "/public",
		AppID:   appID,
		StartTS: t0.UnixNano(),
		Headers: map[string][]string{"Authorization": {"   "}},
	})
	if resp2.start.Status != http.StatusOK || string(resp2.body) != "public:/public" {
		t.Fatalf("whitespace-auth-2 = (status=%d, body=%q), want (200, \"public:/public\")", resp2.start.Status, string(resp2.body))
	}

	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls = %d, want 2", got)
	}
}

func TestTunnelJWTAuth_UsesConfigAuthID(t *testing.T) {
	const (
		cfgAppID      = "550e8400-e29b-41d4-a716-446655440000"
		reqAppID      = "123e4567-e89b-12d3-a456-426614174000"
		rawAuthID     = "  non-uuid-auth:billing/v1  "
		trimmedAuthID = "non-uuid-auth:billing/v1"
		secret        = "auth-id-secret"
		ts            = int64(1700000000333333333)
	)
	t0 := time.Unix(1700000000, 0)

	tokenForAuthID1 := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(15 * time.Minute).Unix(),
		"sub": "u1",
	}, trimmedAuthID, ts, secret)
	tokenForAuthID2 := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(15 * time.Minute).Unix(),
		"sub": "u2",
	}, trimmedAuthID, ts, secret)
	tokenForReqAppID := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(15 * time.Minute).Unix(),
		"sub": "u3",
	}, reqAppID, ts, secret)
	tokenForCfgAppID := buildTestJWT(t, "HS256", map[string]any{"alg": "HS256"}, map[string]any{
		"exp": t0.Add(15 * time.Minute).Unix(),
		"sub": "u4",
	}, cfgAppID, ts, secret)

	var handlerCalls atomic.Int32
	h := startJWTTunnelHarness(t, Config{
		AppName:    "billing",
		AppID:      cfgAppID,
		AuthID:     rawAuthID,
		SecretText: secret,
		Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
			handlerCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok:" + req.ID))
		},
	}, t0)

	if h.client.cfg.AuthID != trimmedAuthID {
		t.Fatalf("cfg.AuthID = %q, want %q", h.client.cfg.AuthID, trimmedAuthID)
	}

	// Token signed with Config.AuthID succeeds even when req.AppID differs from Config.AuthID and Config.AppID.
	respDiffAppID := h.sendReq(t, tunnelRequestMeta{
		ID:      "authid-diff-appid",
		Path:    "/me",
		AppID:   reqAppID,
		StartTS: ts,
		Headers: map[string][]string{"Authorization": {"Bearer " + tokenForAuthID1}},
	})
	if respDiffAppID.start.Status != http.StatusOK || respDiffAppID.end.Error != "" || string(respDiffAppID.body) != "ok:authid-diff-appid" {
		t.Fatalf("authid-diff-appid = (status=%d, err=%q, body=%q), want (200, \"\", \"ok:authid-diff-appid\")",
			respDiffAppID.start.Status, respDiffAppID.end.Error, string(respDiffAppID.body))
	}

	// Token signed with Config.AuthID succeeds when req.AppID is empty.
	respEmptyAppID := h.sendReq(t, tunnelRequestMeta{
		ID:      "authid-empty-appid",
		Path:    "/me",
		AppID:   "",
		StartTS: ts,
		Headers: map[string][]string{"Authorization": {"Bearer " + tokenForAuthID2}},
	})
	if respEmptyAppID.start.Status != http.StatusOK || respEmptyAppID.end.Error != "" || string(respEmptyAppID.body) != "ok:authid-empty-appid" {
		t.Fatalf("authid-empty-appid = (status=%d, err=%q, body=%q), want (200, \"\", \"ok:authid-empty-appid\")",
			respEmptyAppID.start.Status, respEmptyAppID.end.Error, string(respEmptyAppID.body))
	}

	// Token signed with req.AppID instead of Config.AuthID is rejected with 401 without invoking Handler.
	respReqAppIDSig := h.sendReq(t, tunnelRequestMeta{
		ID:      "signed-with-req-appid",
		Path:    "/me",
		AppID:   reqAppID,
		StartTS: ts,
		Headers: map[string][]string{"Authorization": {"Bearer " + tokenForReqAppID}},
	})
	if respReqAppIDSig.start.Status != http.StatusUnauthorized || strings.TrimSpace(respReqAppIDSig.end.Error) == "" {
		t.Fatalf("signed-with-req-appid = (status=%d, err=%q), want (401, non-empty)",
			respReqAppIDSig.start.Status, respReqAppIDSig.end.Error)
	}

	// Token signed with Config.AppID instead of Config.AuthID is also rejected with 401 without invoking Handler.
	respCfgAppIDSig := h.sendReq(t, tunnelRequestMeta{
		ID:      "signed-with-cfg-appid",
		Path:    "/me",
		AppID:   cfgAppID,
		StartTS: ts,
		Headers: map[string][]string{"Authorization": {"Bearer " + tokenForCfgAppID}},
	})
	if respCfgAppIDSig.start.Status != http.StatusUnauthorized || strings.TrimSpace(respCfgAppIDSig.end.Error) == "" {
		t.Fatalf("signed-with-cfg-appid = (status=%d, err=%q), want (401, non-empty)",
			respCfgAppIDSig.start.Status, respCfgAppIDSig.end.Error)
	}

	if got := handlerCalls.Load(); got != 2 {
		t.Fatalf("handlerCalls = %d, want 2", got)
	}
}

func TestTunnelJWTAuth_DisabledWhenAuthConfigIncomplete(t *testing.T) {
	const (
		appID   = "550e8400-e29b-41d4-a716-446655440000"
		rawAuth = "Bearer invalid-not-a-jwt-token"
	)
	t0 := time.Unix(1700000000, 0)

	cases := []struct {
		name       string
		authID     string
		secretText string
	}{
		{
			name:       "neither_set",
			authID:     "",
			secretText: "",
		},
		{
			name:       "only_auth_id_set",
			authID:     "service-auth-id",
			secretText: "",
		},
		{
			name:       "only_secret_text_set",
			authID:     "",
			secretText: "some-secret",
		},
		{
			name:       "whitespace_only_auth_id_with_secret_text",
			authID:     "   \t  ",
			secretText: "some-secret",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotAuth atomic.Value
			h := startJWTTunnelHarness(t, Config{
				AppName:    "billing",
				AppID:      appID,
				AuthID:     tc.authID,
				SecretText: tc.secretText,
				Handler: func(_ context.Context, req *IncomingRequest, w *ResponseWriter) {
					gotAuth.Store(req.Headers.Get("Authorization"))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("passed-through"))
				},
			}, t0)

			if strings.TrimSpace(tc.authID) == "" && h.client.cfg.AuthID != "" {
				t.Fatalf("cfg.AuthID = %q, want empty string after trim", h.client.cfg.AuthID)
			}

			resp := h.sendReq(t, tunnelRequestMeta{
				ID:      "disabled-" + tc.name,
				Path:    "/anything",
				AppID:   appID,
				StartTS: t0.UnixNano(),
				Headers: map[string][]string{"Authorization": {rawAuth}},
			})
			if resp.start.Status != http.StatusOK || resp.end.Error != "" || string(resp.body) != "passed-through" {
				t.Fatalf("response = (status=%d, err=%q, body=%q), want (200, \"\", \"passed-through\")",
					resp.start.Status, resp.end.Error, string(resp.body))
			}
			if auth, _ := gotAuth.Load().(string); auth != rawAuth {
				t.Fatalf("Handler received Authorization = %q, want %q", auth, rawAuth)
			}
		})
	}
}
