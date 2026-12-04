package cwmp

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	ErrConnReqInvalidURL      = errors.New("invalid ConnectionRequestURL")
	ErrConnReqOffSubnet       = errors.New("ConnectionRequestURL host is outside the isolated provisioning subnet")
	ErrConnReqAuthRequired    = errors.New("CPE requires Connection Request credentials (HTTP 401)")
	ErrConnReqRedirectBlocked = errors.New("HTTP redirect blocked on Connection Request")
)

// ConnReqOptions configures an outbound TR-069 Connection Request ("Summon") HTTP GET.
type ConnReqOptions struct {
	URL           string
	Username      string
	Password      string
	AllowedSubnet netip.Prefix
	Timeout       time.Duration
}

// ConnReqResult summarizes the CPE's HTTP response to a Connection Request.
type ConnReqResult struct {
	StatusCode int
	AuthUsed   string
	Latency    time.Duration
}

// TriggerConnectionRequest sends an isolated HTTP GET to the CPE's ConnectionRequestURL
// with RFC 2617/7616 HTTP Digest or Basic authentication if challenged with 401.
func TriggerConnectionRequest(ctx context.Context, opts ConnReqOptions) (*ConnReqResult, error) {
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrConnReqInvalidURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: must be an http:// URL with IPv4 host", ErrConnReqInvalidURL)
	}

	hostIP, err := netip.ParseAddr(u.Hostname())
	if err != nil || !hostIP.Is4() {
		return nil, fmt.Errorf("%w: host %q must be an IPv4 address on the isolated subnet", ErrConnReqInvalidURL, u.Hostname())
	}
	if !opts.AllowedSubnet.IsValid() || !opts.AllowedSubnet.Contains(hostIP) {
		return nil, fmt.Errorf("%w: %s is outside %s", ErrConnReqOffSubnet, hostIP, opts.AllowedSubnet)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cli := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrConnReqRedirectBlocked
		},
	}

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connection request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return &ConnReqResult{
			StatusCode: resp.StatusCode,
			AuthUsed:   "none",
			Latency:    time.Since(start),
		}, nil
	}

	if resp.StatusCode != http.StatusUnauthorized {
		return &ConnReqResult{
			StatusCode: resp.StatusCode,
			AuthUsed:   "none",
			Latency:    time.Since(start),
		}, fmt.Errorf("CPE returned HTTP %d", resp.StatusCode)
	}

	if opts.Username == "" && opts.Password == "" {
		return &ConnReqResult{
			StatusCode: resp.StatusCode,
			AuthUsed:   "none",
			Latency:    time.Since(start),
		}, ErrConnReqAuthRequired
	}

	challenges := resp.Header.Values("WWW-Authenticate")
	authHeader, authKind, err := buildConnReqAuth(challenges, http.MethodGet, u.RequestURI(), opts.Username, opts.Password)
	if err != nil {
		return &ConnReqResult{
			StatusCode: resp.StatusCode,
			AuthUsed:   "none",
			Latency:    time.Since(start),
		}, err
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req2.Header.Set("Authorization", authHeader)

	resp2, err := cli.Do(req2)
	if err != nil {
		return nil, fmt.Errorf("authenticated connection request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 8192))
	_ = resp2.Body.Close()

	res := &ConnReqResult{
		StatusCode: resp2.StatusCode,
		AuthUsed:   authKind,
		Latency:    time.Since(start),
	}
	if resp2.StatusCode >= 200 && resp2.StatusCode < 300 {
		return res, nil
	}
	return res, fmt.Errorf("CPE returned HTTP %d after %s auth", resp2.StatusCode, authKind)
}

func buildConnReqAuth(challenges []string, method, uri, user, pass string) (headerVal string, kind string, err error) {
	for _, ch := range challenges {
		trimmed := strings.TrimSpace(ch)
		if len(trimmed) >= 6 && strings.EqualFold(trimmed[:6], "Digest") {
			hdr, err := buildDigestHeader(trimmed[6:], method, uri, user, pass)
			if err == nil {
				return hdr, "Digest", nil
			}
		}
	}
	for _, ch := range challenges {
		trimmed := strings.TrimSpace(ch)
		if len(trimmed) >= 5 && strings.EqualFold(trimmed[:5], "Basic") {
			tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
			return "Basic " + tok, "Basic", nil
		}
	}
	return "", "", fmt.Errorf("unsupported WWW-Authenticate challenge: %v", challenges)
}

func buildDigestHeader(paramsStr, method, uri, user, pass string) (string, error) {
	params := parseDigestParams(paramsStr)
	realm := params["realm"]
	nonce := params["nonce"]
	if nonce == "" {
		return "", errors.New("digest challenge missing nonce")
	}
	alg := strings.ToUpper(params["algorithm"])
	if alg == "" {
		alg = "MD5"
	}

	var hashFn func(string) string
	switch alg {
	case "MD5", "MD5-SESS":
		hashFn = func(s string) string {
			sum := md5.Sum([]byte(s))
			return hex.EncodeToString(sum[:])
		}
	case "SHA-256", "SHA256":
		hashFn = func(s string) string {
			sum := sha256.Sum256([]byte(s))
			return hex.EncodeToString(sum[:])
		}
	default:
		return "", fmt.Errorf("unsupported digest algorithm %q", alg)
	}

	ha1 := hashFn(fmt.Sprintf("%s:%s:%s", user, realm, pass))
	cnonce := randomHex(8)
	if alg == "MD5-SESS" {
		ha1 = hashFn(fmt.Sprintf("%s:%s:%s", ha1, nonce, cnonce))
	}
	ha2 := hashFn(fmt.Sprintf("%s:%s", method, uri))

	qop := chooseQop(params["qop"])
	nc := "00000001"
	var response string
	if qop != "" {
		response = hashFn(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, qop, ha2))
	} else {
		response = hashFn(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
	}

	parts := []string{
		fmt.Sprintf(`username="%s"`, escapeQuoted(user)),
		fmt.Sprintf(`realm="%s"`, escapeQuoted(realm)),
		fmt.Sprintf(`nonce="%s"`, escapeQuoted(nonce)),
		fmt.Sprintf(`uri="%s"`, escapeQuoted(uri)),
		fmt.Sprintf(`response="%s"`, response),
	}
	if params["algorithm"] != "" {
		parts = append(parts, fmt.Sprintf(`algorithm=%s`, params["algorithm"]))
	}
	if params["opaque"] != "" {
		parts = append(parts, fmt.Sprintf(`opaque="%s"`, escapeQuoted(params["opaque"])))
	}
	if qop != "" {
		parts = append(parts, fmt.Sprintf(`qop=%s`, qop))
		parts = append(parts, fmt.Sprintf(`nc=%s`, nc))
		parts = append(parts, fmt.Sprintf(`cnonce="%s"`, cnonce))
	}
	return "Digest " + strings.Join(parts, ", "), nil
}

func chooseQop(qopList string) string {
	if strings.TrimSpace(qopList) == "" {
		return ""
	}
	for _, q := range strings.Split(qopList, ",") {
		if strings.EqualFold(strings.TrimSpace(q), "auth") {
			return "auth"
		}
	}
	return ""
}

func parseDigestParams(s string) map[string]string {
	out := make(map[string]string)
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			break
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq < 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[i : i+eq]))
		i += eq + 1
		for i < len(s) && s[i] == ' ' {
			i++
		}
		var val string
		if i < len(s) && s[i] == '"' {
			i++
			var sb strings.Builder
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					sb.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				sb.WriteByte(s[i])
				i++
			}
			val = sb.String()
		} else {
			start := i
			for i < len(s) && s[i] != ',' {
				i++
			}
			val = strings.TrimSpace(s[start:i])
		}
		out[key] = val
	}
	return out
}

func escapeQuoted(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
