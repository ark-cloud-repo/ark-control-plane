package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTokenTTL        = 12 * time.Hour
	MinPBKDF2Iterations    = 100000
	MaxPBKDF2Iterations    = 10000000
	defaultPBKDF2Iter      = 120000
	defaultPBKDF2SaltBytes = 16
	defaultPBKDF2KeyBytes  = 32
)

type JWTClaims struct {
	Sub    string   `json:"sub"`
	Email  string   `json:"email,omitempty"`
	Groups []string `json:"groups,omitempty"`
	Iat    int64    `json:"iat"`
	Exp    int64    `json:"exp"`
}

type TokenManager struct {
	secret []byte
}

func NewTokenManager(secret []byte) (*TokenManager, error) {
	if len(secret) == 0 {
		return nil, errors.New("jwt signing secret is required")
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &TokenManager{secret: cp}, nil
}

func EnsureTokenManager(dataDir, configuredSecret string) (*TokenManager, error) {
	if configuredSecret != "" {
		return NewTokenManager([]byte(configuredSecret))
	}
	if strings.TrimSpace(dataDir) == "" {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate ephemeral jwt key: %w", err)
		}
		return &TokenManager{secret: secret}, nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir for jwt key: %w", err)
	}
	keyPath := filepath.Join(dataDir, "jwt.key")
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) >= 32 {
		return NewTokenManager(raw)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate jwt key: %w", err)
	}
	if err := os.WriteFile(keyPath, secret, 0o600); err != nil {
		return nil, fmt.Errorf("persist jwt key: %w", err)
	}
	return &TokenManager{secret: secret}, nil
}

func (m *TokenManager) Sign(actor string, groups []string, ttl time.Duration) (string, time.Time, error) {
	if m == nil || len(m.secret) == 0 {
		return "", time.Time{}, errors.New("token manager uninitialized")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return "", time.Time{}, errors.New("actor is required")
	}
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)

	headerJSON, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", time.Time{}, err
	}
	claims := JWTClaims{
		Sub:    actor,
		Email:  actor,
		Groups: append([]string(nil), groups...),
		Iat:    now.Unix(),
		Exp:    exp.Unix(),
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := m.signInput(signingInput)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), exp, nil
}

func (m *TokenManager) Verify(token string) (*JWTClaims, error) {
	if m == nil || len(m.secret) == 0 {
		return nil, errors.New("token manager uninitialized")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid jwt header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, errors.New("invalid jwt header")
	}
	if hdr.Alg != "HS256" {
		return nil, errors.New("unsupported jwt algorithm")
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid jwt signature encoding")
	}
	expectedSig := m.signInput(parts[0] + "." + parts[1])
	if !hmac.Equal(gotSig, expectedSig) {
		return nil, errors.New("invalid jwt signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid jwt payload encoding")
	}
	var claims JWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid jwt claims")
	}
	if claims.Exp <= 0 || time.Now().UTC().Unix() >= claims.Exp {
		return nil, errors.New("jwt expired")
	}
	if strings.TrimSpace(claims.Sub) == "" && strings.TrimSpace(claims.Email) == "" {
		return nil, errors.New("jwt missing subject")
	}
	return &claims, nil
}

func (m *TokenManager) signInput(input string) []byte {
	mac := hmac.New(sha256.New, m.secret)
	_, _ = mac.Write([]byte(input))
	return mac.Sum(nil)
}

func HashPasswordPBKDF2(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, defaultPBKDF2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	dk := pbkdf2SHA256([]byte(password), salt, defaultPBKDF2Iter, defaultPBKDF2KeyBytes)
	return fmt.Sprintf(
		"pbkdf2_sha256$%d$%s$%s",
		defaultPBKDF2Iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

func VerifyPasswordPBKDF2(encodedHash, password string) bool {
	if encodedHash == "" || password == "" {
		return false
	}
	iterStr, saltRaw, hashRaw, isPasslib, ok := splitPBKDF2Hash(encodedHash)
	if !ok {
		return false
	}
	iters, err := strconv.Atoi(iterStr)
	if err != nil || iters < MinPBKDF2Iterations || iters > MaxPBKDF2Iterations {
		return false
	}
	salt, err := decodeFlexibleBase64(saltRaw, isPasslib)
	if err != nil || len(salt) < 8 {
		return false
	}
	expectedHash, err := decodeFlexibleBase64(hashRaw, isPasslib)
	if err != nil || len(expectedHash) < 16 {
		return false
	}
	derived := pbkdf2SHA256([]byte(password), salt, iters, len(expectedHash))
	return subtle.ConstantTimeCompare(derived, expectedHash) == 1
}

func splitPBKDF2Hash(encoded string) (iterStr, saltRaw, hashRaw string, isPasslib bool, ok bool) {
	encoded = strings.TrimSpace(encoded)
	if strings.HasPrefix(encoded, "$pbkdf2-sha256$") {
		parts := strings.Split(encoded, "$")
		if len(parts) != 5 || parts[1] != "pbkdf2-sha256" {
			return "", "", "", false, false
		}
		return parts[2], parts[3], parts[4], true, true
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || (parts[0] != "pbkdf2_sha256" && parts[0] != "pbkdf2-sha256") {
		return "", "", "", false, false
	}
	return parts[1], parts[2], parts[3], false, true
}

func decodeFlexibleBase64(raw string, passlibAB64 bool) ([]byte, error) {
	if passlibAB64 {
		normalized := strings.ReplaceAll(raw, ".", "+")
		if b, err := base64.RawStdEncoding.DecodeString(normalized); err == nil {
			return b, nil
		}
	}
	encodings := []*base64.Encoding{
		base64.RawStdEncoding,
		base64.StdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(raw); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		h := hmac.New(sha256.New, key)
		_, _ = h.Write(data)
		return h.Sum(nil)
	}
	const hashLen = sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	saltBlock := make([]byte, len(salt)+4)
	copy(saltBlock, salt)

	for block := 1; block <= numBlocks; block++ {
		saltBlock[len(salt)] = byte(block >> 24)
		saltBlock[len(salt)+1] = byte(block >> 16)
		saltBlock[len(salt)+2] = byte(block >> 8)
		saltBlock[len(salt)+3] = byte(block)

		u = prf(password, saltBlock)
		copy(t, u)
		for i := 2; i <= iter; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
