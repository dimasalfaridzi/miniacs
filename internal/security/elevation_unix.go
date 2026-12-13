//go:build !windows

package security

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// IsElevated reports whether the current process runs as root (euid 0) or holds
// Linux CAP_NET_ADMIN and CAP_NET_RAW effective capabilities.
func IsElevated() bool {
	if os.Geteuid() == 0 {
		return true
	}
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/self/status"); err == nil {
			for _, ln := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(ln, "CapEff:") {
					hexStr := strings.TrimSpace(strings.TrimPrefix(ln, "CapEff:"))
					if mask, err := strconv.ParseUint(hexStr, 16, 64); err == nil {
						const capNetAdmin = uint64(1) << 12
						const capNetRaw = uint64(1) << 13
						if (mask&capNetAdmin) != 0 && (mask&capNetRaw) != 0 {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// RelaunchElevated returns guidance on running with elevated privileges on Unix systems.
func RelaunchElevated() error {
	exe, _ := os.Executable()
	if exe == "" {
		exe = "miniacs"
	}
	if runtime.GOOS == "linux" {
		return fmt.Errorf("root or network capabilities required: re-run with sudo %s (or grant cap_net_raw,cap_net_admin,cap_net_bind_service+eip)", exe)
	}
	return fmt.Errorf("root privileges required: re-run with sudo %s", exe)
}
