package dhcp

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// LeaseState tracks whether an IP allocation is a tentative offer or a committed lease.
type LeaseState string

const (
	StateOffered LeaseState = "offered"
	StateLeased  LeaseState = "leased"
)

// ClientMeta captures identifying DHCP client options for display in the GUI.
type ClientMeta struct {
	Hostname     string
	VendorClass  string
	ClientID     string
	OUI          string
	Serial       string
	ProductClass string
	USPVendor    bool
}

// Lease represents an active or offered DHCPv4 address assignment.
type Lease struct {
	MAC          string
	IP           netip.Addr
	Hostname     string
	VendorClass  string
	ClientID     string
	OUI          string
	Serial       string
	ProductClass string
	State        LeaseState
	Expires      time.Time
	Updated      time.Time
}

// Allocator manages an in-memory IPv4 address pool for MiniACS's isolated DHCP service.
type Allocator struct {
	mu        sync.Mutex
	poolStart uint32
	poolEnd   uint32
	leaseTTL  time.Duration
	offerTTL  time.Duration
	leases    map[string]*Lease
	ipToMAC   map[netip.Addr]string
	declined  map[netip.Addr]time.Time
}

// NewAllocator constructs a pool allocator covering [start, end] inclusive.
func NewAllocator(start, end netip.Addr, leaseTTL, offerTTL time.Duration) *Allocator {
	if offerTTL <= 0 {
		offerTTL = 60 * time.Second
	}
	if leaseTTL <= 0 {
		leaseTTL = 300 * time.Second
	}
	return &Allocator{
		poolStart: addrToU32(start),
		poolEnd:   addrToU32(end),
		leaseTTL:  leaseTTL,
		offerTTL:  offerTTL,
		leases:    make(map[string]*Lease),
		ipToMAC:   make(map[netip.Addr]string),
		declined:  make(map[netip.Addr]time.Time),
	}
}

// AllocateOffer reserves an IPv4 address for a DHCPDISCOVER client.
func (a *Allocator) AllocateOffer(mac string, requestedIP netip.Addr, meta ClientMeta, now time.Time) (Lease, bool) {
	mac = normalizeMAC(mac)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(now)

	// Reuse existing offer/lease for this MAC if still valid in pool.
	if existing, ok := a.leases[mac]; ok {
		if a.inPool(existing.IP) && !a.isDeclinedLocked(existing.IP, now) {
			applyMeta(existing, meta)
			if existing.State == StateOffered {
				existing.Expires = now.Add(a.offerTTL)
			}
			existing.Updated = now
			return *existing, true
		}
		delete(a.ipToMAC, existing.IP)
		delete(a.leases, mac)
	}

	var chosen netip.Addr
	if requestedIP.Is4() && a.inPool(requestedIP) && !a.isDeclinedLocked(requestedIP, now) {
		if owner, used := a.ipToMAC[requestedIP]; !used || owner == mac {
			chosen = requestedIP
		}
	}
	if !chosen.IsValid() {
		for u := a.poolStart; u <= a.poolEnd; u++ {
			cand := u32ToAddr(u)
			if a.isDeclinedLocked(cand, now) {
				continue
			}
			if _, used := a.ipToMAC[cand]; !used {
				chosen = cand
				break
			}
		}
	}
	if !chosen.IsValid() {
		return Lease{}, false
	}

	l := &Lease{
		MAC:     mac,
		IP:      chosen,
		State:   StateOffered,
		Expires: now.Add(a.offerTTL),
		Updated: now,
	}
	applyMeta(l, meta)
	a.leases[mac] = l
	a.ipToMAC[chosen] = mac
	return *l, true
}

// CommitRequest promotes an offer or renews/allocates a requested IP on DHCPREQUEST.
func (a *Allocator) CommitRequest(mac string, requestedIP netip.Addr, meta ClientMeta, now time.Time) (Lease, bool) {
	mac = normalizeMAC(mac)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(now)

	if !requestedIP.Is4() || !a.inPool(requestedIP) || a.isDeclinedLocked(requestedIP, now) {
		return Lease{}, false
	}

	if owner, used := a.ipToMAC[requestedIP]; used && owner != mac {
		return Lease{}, false
	}

	// If this MAC previously held a different IP, release the old one.
	if existing, ok := a.leases[mac]; ok && existing.IP != requestedIP {
		delete(a.ipToMAC, existing.IP)
		delete(a.leases, mac)
	}

	l := a.leases[mac]
	if l == nil {
		l = &Lease{MAC: mac, IP: requestedIP}
		a.leases[mac] = l
	}
	l.IP = requestedIP
	l.State = StateLeased
	l.Expires = now.Add(a.leaseTTL)
	l.Updated = now
	applyMeta(l, meta)
	a.ipToMAC[requestedIP] = mac
	return *l, true
}

// Release removes a lease or pending offer for mac.
func (a *Allocator) Release(mac string) bool {
	mac = normalizeMAC(mac)
	a.mu.Lock()
	defer a.mu.Unlock()
	l, ok := a.leases[mac]
	if !ok {
		return false
	}
	delete(a.ipToMAC, l.IP)
	delete(a.leases, mac)
	return true
}

// ReleaseOffer removes only tentative offers (used when client selects another DHCP server).
func (a *Allocator) ReleaseOffer(mac string) {
	mac = normalizeMAC(mac)
	a.mu.Lock()
	defer a.mu.Unlock()
	l, ok := a.leases[mac]
	if ok && l.State == StateOffered {
		delete(a.ipToMAC, l.IP)
		delete(a.leases, mac)
	}
}

// Decline marks an address unavailable for 5 minutes and clears the client's lease.
func (a *Allocator) Decline(mac string, ip netip.Addr, now time.Time) {
	mac = normalizeMAC(mac)
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, ok := a.leases[mac]; ok {
		delete(a.ipToMAC, l.IP)
		delete(a.leases, mac)
	}
	if ip.Is4() && a.inPool(ip) {
		a.declined[ip] = now.Add(5 * time.Minute)
	}
}

// Expire purges expired offers, expired leases, and expired decline markers.
func (a *Allocator) Expire(now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.expireLocked(now)
}

// Snapshot returns a sorted copy of all active offers and leases.
func (a *Allocator) Snapshot() []Lease {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Lease, 0, len(a.leases))
	for _, l := range a.leases {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		return addrToU32(out[i].IP) < addrToU32(out[j].IP)
	})
	return out
}

func (a *Allocator) expireLocked(now time.Time) int {
	removed := 0
	for mac, l := range a.leases {
		if !l.Expires.IsZero() && now.After(l.Expires) {
			delete(a.ipToMAC, l.IP)
			delete(a.leases, mac)
			removed++
		}
	}
	for ip, exp := range a.declined {
		if now.After(exp) {
			delete(a.declined, ip)
		}
	}
	return removed
}

func (a *Allocator) isDeclinedLocked(ip netip.Addr, now time.Time) bool {
	exp, ok := a.declined[ip]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(a.declined, ip)
		return false
	}
	return true
}

func (a *Allocator) inPool(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	u := addrToU32(ip)
	return u >= a.poolStart && u <= a.poolEnd
}

func applyMeta(l *Lease, m ClientMeta) {
	if m.Hostname != "" {
		l.Hostname = m.Hostname
	}
	if m.VendorClass != "" {
		l.VendorClass = m.VendorClass
	}
	if m.ClientID != "" {
		l.ClientID = m.ClientID
	}
	if m.OUI != "" {
		l.OUI = m.OUI
	}
	if m.Serial != "" {
		l.Serial = m.Serial
	}
	if m.ProductClass != "" {
		l.ProductClass = m.ProductClass
	}
}

func normalizeMAC(mac string) string {
	return strings.ToLower(strings.TrimSpace(mac))
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func u32ToAddr(u uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], u)
	return netip.AddrFrom4(b)
}
