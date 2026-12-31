package server

import (
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func testJWTClaims(iss string, aud []string, pwd int64) sessionClaims {
	return sessionClaims{
		Pwd: pwd,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    iss,
			Audience:  aud,
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
}

func signTestJWT(t *testing.T, method jwt.SigningMethod, key any, c sessionClaims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(method, c).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// New tokens carry iss, aud and jti and are accepted; none is issued without a jti or a subject.
func TestSignJWTSetsIssuerAndAudience(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := signSessionJWT(key, 3, "sid-1", "ARTEX", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := parseSessionJWT(tok, key)
	if !ok {
		t.Fatal("new token rejected")
	}
	if claims.Issuer != jwtIssuer || !slices.Equal(claims.Audience, jwt.ClaimStrings{jwtAudience}) || claims.ID != "sid-1" {
		t.Errorf("iss=%q aud=%v jti=%q, want %q, [%q] and sid-1", claims.Issuer, claims.Audience, claims.ID, jwtIssuer, jwtAudience)
	}
	if _, err := signSessionJWT(key, 3, "", "ARTEX", time.Now().Add(time.Hour)); err == nil {
		t.Error("a token without a jti was issued")
	}
	if _, err := signSessionJWT(key, 3, "sid-1", "", time.Now().Add(time.Hour)); err == nil {
		t.Error("a token without a subject was issued")
	}
	if !verifyJWT(tok, key, 3) {
		t.Error("new token not accepted by verifyJWT")
	}
}

func TestVerifyJWTClaimsAndAlgorithm(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	aud := []string{jwtAudience}
	for _, tc := range []struct {
		name   string
		tok    string
		accept bool
	}{
		// Tokens issued by earlier releases have no iss or aud and keep working.
		{"legacy claims, HS256", signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims("", nil, 0)), true},
		{"iss without aud", signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims(jwtIssuer, nil, 0)), true},
		{"aud without iss", signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims("", aud, 0)), true},
		{"aud list with ours", signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims(jwtIssuer, []string{"other", jwtAudience}, 0)), true},
		{"wrong iss", signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims("someone-else", aud, 0)), false},
		{"wrong aud", signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims(jwtIssuer, []string{"other-api"}, 0)), false},
		{"HS384", signTestJWT(t, jwt.SigningMethodHS384, key, testJWTClaims(jwtIssuer, aud, 0)), false},
		{"HS512", signTestJWT(t, jwt.SigningMethodHS512, key, testJWTClaims(jwtIssuer, aud, 0)), false},
		{"HS512 legacy claims", signTestJWT(t, jwt.SigningMethodHS512, key, testJWTClaims("", nil, 0)), false},
		{"alg none", signTestJWT(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, testJWTClaims(jwtIssuer, aud, 0)), false},
		{"other key", signTestJWT(t, jwt.SigningMethodHS256, []byte("another-key-another-key-another-k"), testJWTClaims(jwtIssuer, aud, 0)), false},
	} {
		if got := verifyJWT(tc.tok, key, 0); got != tc.accept {
			t.Errorf("%s: verifyJWT=%v, want %v", tc.name, got, tc.accept)
		}
	}
}

// The password version check still applies to legacy tokens.
func TestVerifyJWTLegacyTokenPasswordVersion(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	tok := signTestJWT(t, jwt.SigningMethodHS256, key, testJWTClaims("", nil, 2))
	if !verifyJWT(tok, key, 2) {
		t.Error("legacy token at the current password version rejected")
	}
	if verifyJWT(tok, key, 3) {
		t.Error("legacy token at an old password version accepted")
	}
}
