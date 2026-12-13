//go:build !windows

package network

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfiguratorUnixApplyAndRestore(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			recPath := filepath.Join(t.TempDir(), "recovery.json")
			runner := &fakeRunner{}
			assigned := false
			cfg := &Configurator{
				Runner: runner,
				Enumerate: func() ([]Adapter, error) {
					ips := []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}
					if assigned {
						ips = []netip.Prefix{netip.MustParsePrefix("192.168.77.1/24")}
					}
					return []Adapter{{Index: 2, Name: "eth1", IPv4: ips}}, nil
				},
				IsElevated:   func() bool { return true },
				RecoveryPath: recPath,
				PollTimeout:  200 * time.Millisecond,
				PollInterval: 10 * time.Millisecond,
			}
			cfg.Runner = &callbackRunner{inner: runner, onRun: func(name string, args []string) {
				if name == "ip" || name == "ifconfig" {
					assigned = true
				}
			}}

			orig := Adapter{Index: 2, Name: "eth1", IPv4: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}}
			if err := cfg.applyForOS(goos, orig, "192.168.77.1", "255.255.255.0"); err != nil {
				t.Fatalf("applyForOS(%s): %v", goos, err)
			}
			if err := cfg.restoreForOS(goos); err != nil {
				t.Fatalf("restoreForOS(%s): %v", goos, err)
			}
			if pend, err := cfg.PendingRecovery(); err != nil || pend != nil {
				t.Fatalf("expected recovery.json cleaned after restore, got %+v err=%v", pend, err)
			}
			var cmds []string
			for _, c := range runner.cmds {
				cmds = append(cmds, c.name+" "+strings.Join(c.args, " "))
			}
			joined := strings.Join(cmds, "\n")
			if goos == "linux" && (!strings.Contains(joined, "ip addr add 192.168.77.1/24 dev eth1") || !strings.Contains(joined, "ip addr add 10.0.0.5/24 dev eth1")) {
				t.Fatalf("missing expected linux ip commands:\n%s", joined)
			}
			if goos == "darwin" && (!strings.Contains(joined, "ifconfig eth1 inet 192.168.77.1 netmask 255.255.255.0 up") || !strings.Contains(joined, "ifconfig eth1 inet 10.0.0.5 netmask 255.255.255.0 up")) {
				t.Fatalf("missing expected darwin ifconfig commands:\n%s", joined)
			}
		})
	}
}
