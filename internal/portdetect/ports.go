package portdetect

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// MaxProbeListeners bounds how many TCP probe ports can be opened concurrently
// so range scans stay fast and predictable on Windows.
const MaxProbeListeners = 2048

// ParsePortSpec parses comma- or whitespace-separated ports and inclusive ranges
// (for example: "80, 443, 7547, 8000-8090"), returning a sorted deduplicated slice.
func ParsePortSpec(spec string) ([]uint16, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	fields := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	if len(fields) == 0 {
		return nil, nil
	}

	seen := make(map[uint16]struct{})
	for _, tok := range fields {
		if strings.Contains(tok, "-") {
			parts := strings.Split(tok, "-")
			if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
				return nil, fmt.Errorf("invalid port range %q", tok)
			}
			start, err1 := parsePortNumber(parts[0])
			if err1 != nil {
				return nil, fmt.Errorf("invalid range start in %q: %w", tok, err1)
			}
			end, err2 := parsePortNumber(parts[1])
			if err2 != nil {
				return nil, fmt.Errorf("invalid range end in %q: %w", tok, err2)
			}
			if start > end {
				return nil, fmt.Errorf("port range start %d > end %d in %q", start, end, tok)
			}
			if int(end-start+1)+len(seen) > 65535 {
				return nil, fmt.Errorf("port specification exceeds 65535 ports")
			}
			for p := int(start); p <= int(end); p++ {
				seen[uint16(p)] = struct{}{}
			}
		} else {
			p, err := parsePortNumber(tok)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", tok, err)
			}
			seen[p] = struct{}{}
		}
	}

	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func parsePortNumber(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port must be 1..65535 (got %q)", s)
	}
	return uint16(n), nil
}

// PortFilter matches destination ports against an optional parsed port set.
// An empty PortFilter matches every port (1..65535).
type PortFilter struct {
	set map[uint16]struct{}
}

// NewPortFilter builds a PortFilter from a port/range specification string.
func NewPortFilter(spec string) (PortFilter, error) {
	ports, err := ParsePortSpec(spec)
	if err != nil {
		return PortFilter{}, err
	}
	if len(ports) == 0 {
		return PortFilter{}, nil
	}
	m := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		m[p] = struct{}{}
	}
	return PortFilter{set: m}, nil
}

// Match returns true if the filter is empty (all ports) or contains port.
func (f PortFilter) Match(port uint16) bool {
	if len(f.set) == 0 {
		return true
	}
	_, ok := f.set[port]
	return ok
}

// FormatPortSpec compresses a port slice into a compact netsh-compatible string
// with no spaces (for example: "80,443,8000-8010,8080").
func FormatPortSpec(ports []uint16) string {
	if len(ports) == 0 {
		return ""
	}
	seen := make(map[uint16]struct{}, len(ports))
	uniq := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p == 0 {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			uniq = append(uniq, p)
		}
	}
	if len(uniq) == 0 {
		return ""
	}
	sort.Slice(uniq, func(i, j int) bool { return uniq[i] < uniq[j] })

	var parts []string
	start := uniq[0]
	end := uniq[0]
	flush := func() {
		if start == end {
			parts = append(parts, strconv.Itoa(int(start)))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, end))
		}
	}
	for i := 1; i < len(uniq); i++ {
		if uniq[i] == end+1 {
			end = uniq[i]
		} else {
			flush()
			start = uniq[i]
			end = uniq[i]
		}
	}
	flush()
	return strings.Join(parts, ",")
}
