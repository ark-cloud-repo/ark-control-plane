package images

import (
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"regexp"
	"strings"
)

const sha512CryptRounds = 656000

const MaxCloudInitPasswordBytes = 128

const cryptB64Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var usernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func ValidateUsername(username string) error {
	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		return fmt.Errorf("cloud-init username is required")
	}
	if !usernamePattern.MatchString(trimmed) {
		return fmt.Errorf("invalid cloud-init username %q", trimmed)
	}
	return nil
}

func ValidateSSHPublicKeys(keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	cleaned := make([]string, 0, len(keys))
	for _, raw := range keys {
		for _, line := range strings.Split(raw, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			upper := strings.ToUpper(trimmed)
			if strings.Contains(upper, "PRIVATE KEY") {
				return nil, fmt.Errorf("PRIVATE_KEY_FORBIDDEN: SSH private keys must never be provided in ssh_authorized_keys")
			}
			if !strings.HasPrefix(trimmed, "ssh-") &&
				!strings.HasPrefix(trimmed, "ecdsa-sha2-") &&
				!strings.HasPrefix(trimmed, "sk-") {
				return nil, fmt.Errorf("INVALID_SSH_KEY: unsupported SSH public key prefix")
			}
			cleaned = append(cleaned, trimmed)
		}
	}
	return cleaned, nil
}

func ValidatePassword(password string) error {
	if len(password) > MaxCloudInitPasswordBytes {
		return fmt.Errorf("INVALID_PASSWORD: password exceeds maximum length of %d bytes", MaxCloudInitPasswordBytes)
	}
	if strings.IndexByte(password, 0) >= 0 {
		return fmt.Errorf("INVALID_PASSWORD: password must not contain NUL bytes")
	}
	return nil
}

func GenerateCryptSalt() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var out [16]byte
	for i := 0; i < 16; i++ {
		out[i] = cryptB64Alphabet[int(raw[i])%len(cryptB64Alphabet)]
	}
	return string(out[:]), nil
}

func HashSHA512Crypt(password, salt string, rounds int) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	if len(salt) > 16 {
		salt = salt[:16]
	}
	if salt == "" {
		return "", fmt.Errorf("salt is required")
	}
	if rounds < 1000 {
		rounds = 1000
	}
	if rounds > 999999999 {
		rounds = 999999999
	}

	key := []byte(password)
	saltBytes := []byte(salt)

	alt := sha512.New()
	alt.Write(key)
	alt.Write(saltBytes)
	alt.Write(key)
	altSum := alt.Sum(nil)

	ctx := sha512.New()
	ctx.Write(key)
	ctx.Write(saltBytes)
	for cnt := len(key); cnt >= 64; cnt -= 64 {
		ctx.Write(altSum)
	}
	ctx.Write(altSum[:len(key)%64])

	for cnt := len(key); cnt > 0; cnt >>= 1 {
		if cnt&1 != 0 {
			ctx.Write(altSum)
		} else {
			ctx.Write(key)
		}
	}
	aSum := ctx.Sum(nil)

	dp := sha512.New()
	for i := 0; i < len(key); i++ {
		dp.Write(key)
	}
	dpSum := dp.Sum(nil)
	pBytes := repeatBytes(dpSum, len(key))

	ds := sha512.New()
	for i := 0; i < 16+int(aSum[0]); i++ {
		ds.Write(saltBytes)
	}
	dsSum := ds.Sum(nil)
	sBytes := repeatBytes(dsSum, len(saltBytes))

	cSum := aSum
	for i := 0; i < rounds; i++ {
		c := sha512.New()
		if i&1 != 0 {
			c.Write(pBytes)
		} else {
			c.Write(cSum)
		}
		if i%3 != 0 {
			c.Write(sBytes)
		}
		if i%7 != 0 {
			c.Write(pBytes)
		}
		if i&1 != 0 {
			c.Write(cSum)
		} else {
			c.Write(pBytes)
		}
		cSum = c.Sum(nil)
	}

	var encoded strings.Builder
	if rounds != 5000 {
		fmt.Fprintf(&encoded, "$6$rounds=%d$%s$", rounds, salt)
	} else {
		fmt.Fprintf(&encoded, "$6$%s$", salt)
	}
	b64Triplet(&encoded, cSum[0], cSum[21], cSum[42], 4)
	b64Triplet(&encoded, cSum[22], cSum[43], cSum[1], 4)
	b64Triplet(&encoded, cSum[44], cSum[2], cSum[23], 4)
	b64Triplet(&encoded, cSum[3], cSum[24], cSum[45], 4)
	b64Triplet(&encoded, cSum[25], cSum[46], cSum[4], 4)
	b64Triplet(&encoded, cSum[47], cSum[5], cSum[26], 4)
	b64Triplet(&encoded, cSum[6], cSum[27], cSum[48], 4)
	b64Triplet(&encoded, cSum[28], cSum[49], cSum[7], 4)
	b64Triplet(&encoded, cSum[50], cSum[8], cSum[29], 4)
	b64Triplet(&encoded, cSum[9], cSum[30], cSum[51], 4)
	b64Triplet(&encoded, cSum[31], cSum[52], cSum[10], 4)
	b64Triplet(&encoded, cSum[53], cSum[11], cSum[32], 4)
	b64Triplet(&encoded, cSum[12], cSum[33], cSum[54], 4)
	b64Triplet(&encoded, cSum[34], cSum[55], cSum[13], 4)
	b64Triplet(&encoded, cSum[56], cSum[14], cSum[35], 4)
	b64Triplet(&encoded, cSum[15], cSum[36], cSum[57], 4)
	b64Triplet(&encoded, cSum[37], cSum[58], cSum[16], 4)
	b64Triplet(&encoded, cSum[59], cSum[17], cSum[38], 4)
	b64Triplet(&encoded, cSum[18], cSum[39], cSum[60], 4)
	b64Triplet(&encoded, cSum[40], cSum[61], cSum[19], 4)
	b64Triplet(&encoded, cSum[62], cSum[20], cSum[41], 4)
	b64Triplet(&encoded, 0, 0, cSum[63], 2)
	return encoded.String(), nil
}

func repeatBytes(block []byte, totalLen int) []byte {
	out := make([]byte, 0, totalLen)
	for len(out) < totalLen {
		rem := totalLen - len(out)
		if rem >= len(block) {
			out = append(out, block...)
		} else {
			out = append(out, block[:rem]...)
		}
	}
	return out
}

func b64Triplet(dst *strings.Builder, b2, b1, b0 byte, n int) {
	w := (uint32(b2) << 16) | (uint32(b1) << 8) | uint32(b0)
	for i := 0; i < n; i++ {
		dst.WriteByte(cryptB64Alphabet[w&0x3f])
		w >>= 6
	}
}
