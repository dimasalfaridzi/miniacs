//go:build windows

package security

import (
	"encoding/base64"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var dpapiEntropy = []byte("MiniACS-v1")

// Protect encrypts plaintext using Windows DPAPI (current-user scope, no UI).
func Protect(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}
	inBlob := bytesToBlob(plaintext)
	entropyBlob := bytesToBlob(dpapiEntropy)
	var outBlob windows.DataBlob
	err := windows.CryptProtectData(&inBlob, nil, &entropyBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob)
	if err != nil {
		return nil, fmt.Errorf("dpapi protect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	return blobToBytes(&outBlob), nil
}

// Unprotect decrypts DPAPI ciphertext back into plaintext.
func Unprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	inBlob := bytesToBlob(ciphertext)
	entropyBlob := bytesToBlob(dpapiEntropy)
	var outBlob windows.DataBlob
	err := windows.CryptUnprotectData(&inBlob, nil, &entropyBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob)
	if err != nil {
		return nil, fmt.Errorf("dpapi unprotect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	return blobToBytes(&outBlob), nil
}

// ProtectString encrypts a string with DPAPI and returns base64-encoded ciphertext.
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

// UnprotectString decodes base64 DPAPI ciphertext and decrypts it into plaintext.
func UnprotectString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode dpapi base64: %w", err)
	}
	plain, err := Unprotect(raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func bytesToBlob(data []byte) windows.DataBlob {
	if len(data) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{
		Size: uint32(len(data)),
		Data: &data[0],
	}
}

func blobToBytes(blob *windows.DataBlob) []byte {
	if blob == nil || blob.Size == 0 || blob.Data == nil {
		return nil
	}
	src := unsafe.Slice(blob.Data, blob.Size)
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}
