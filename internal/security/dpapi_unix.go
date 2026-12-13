//go:build !windows

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const secretKeyVersion = byte(0x01)

var (
	unixKeyMu   sync.Mutex
	unixKeyOnce []byte
)

// Protect encrypts plaintext using AES-256-GCM keyed by a per-user 0600 keyfile under UserConfigDir.
func Protect(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}
	key, err := loadOrCreateUnixKey()
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, []byte("MiniACS-v1"))
	out := make([]byte, 0, 1+len(nonce)+len(sealed))
	out = append(out, secretKeyVersion)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// Unprotect decrypts AES-256-GCM ciphertext created by Protect back into plaintext.
func Unprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if ciphertext[0] != secretKeyVersion {
		return nil, fmt.Errorf("unsupported encrypted secret version 0x%02x", ciphertext[0])
	}
	key, err := loadOrCreateUnixKey()
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < 1+ns {
		return nil, errors.New("truncated secret ciphertext")
	}
	nonce := ciphertext[1 : 1+ns]
	sealed := ciphertext[1+ns:]
	plain, err := gcm.Open(nil, nonce, sealed, []byte("MiniACS-v1"))
	if err != nil {
		return nil, fmt.Errorf("decrypt secret: %w", err)
	}
	return plain, nil
}

// ProtectString encrypts a string and returns base64-encoded ciphertext.
func ProtectString(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	raw, err := Protect([]byte(plaintext))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// UnprotectString decodes base64 ciphertext and decrypts it into plaintext.
func UnprotectString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode secret base64: %w", err)
	}
	plain, err := Unprotect(raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func loadOrCreateUnixKey() ([]byte, error) {
	unixKeyMu.Lock()
	defer unixKeyMu.Unlock()
	if len(unixKeyOnce) == 32 {
		return unixKeyOnce, nil
	}

	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	keyDir := filepath.Join(dir, "MiniACS")
	keyPath := filepath.Join(keyDir, "secret.key")

	if data, err := os.ReadFile(keyPath); err == nil && len(data) == 32 {
		unixKeyOnce = data
		return unixKeyOnce, nil
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret key dir: %w", err)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate secret key: %w", err)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	unixKeyOnce = key
	return unixKeyOnce, nil
}
