package cwmp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// StagedFile describes a local file staged by the operator for a TR-069 Download RPC.
type StagedFile struct {
	Token    string
	Path     string
	Filename string
	Size     int64
}

// FileStore maps random one-time/session tokens to operator-approved local files
// served strictly on MiniACS's isolated CWMP HTTP listener under /files/<token>/<name>.
type FileStore struct {
	mu    sync.RWMutex
	files map[string]StagedFile
}

// NewFileStore constructs an empty FileStore.
func NewFileStore() *FileStore {
	return &FileStore{
		files: make(map[string]StagedFile),
	}
}

// Stage validates localPath exists as a regular file and registers it under a random token.
func (fs *FileStore) Stage(localPath string) (StagedFile, error) {
	info, err := os.Stat(localPath)
	if err != nil {
		return StagedFile{}, fmt.Errorf("stat file: %w", err)
	}
	if info.IsDir() {
		return StagedFile{}, fmt.Errorf("%q is a directory", localPath)
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	tok := hex.EncodeToString(b[:])
	sf := StagedFile{
		Token:    tok,
		Path:     localPath,
		Filename: filepath.Base(localPath),
		Size:     info.Size(),
	}
	fs.mu.Lock()
	fs.files[tok] = sf
	fs.mu.Unlock()
	return sf, nil
}

// ServeHTTP serves staged files for GET/HEAD under /files/<token>/<filename>.
func (fs *FileStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/files/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	tok := parts[0]
	fs.mu.RLock()
	sf, ok := fs.files[tok]
	fs.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, sf.Path)
}
