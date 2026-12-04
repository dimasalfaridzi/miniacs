package cwmp

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestTriggerConnectionRequestOpenAndBlockedOffSubnet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Off-subnet must be refused before any network request.
	_, err := TriggerConnectionRequest(context.Background(), ConnReqOptions{
		URL:           srv.URL + "/cr",
		AllowedSubnet: netip.MustParsePrefix("192.168.77.0/24"),
	})
	if !errors.Is(err, ErrConnReqOffSubnet) {
		t.Fatalf("expected ErrConnReqOffSubnet, got %v", err)
	}

	res, err := TriggerConnectionRequest(context.Background(), ConnReqOptions{
		URL:           srv.URL + "/cr",
		AllowedSubnet: netip.MustParsePrefix("127.0.0.0/8"),
	})
	if err != nil || res.StatusCode != http.StatusOK || res.AuthUsed != "none" {
		t.Fatalf("open ConnReq failed: res=%+v err=%v", res, err)
	}
}

func TestTriggerConnectionRequestDigestMD5AndSHA256AndBasic(t *testing.T) {
	user := "cr-user"
	pass := "example-cr-pw"
	nonce := "dcd98b7102dd2f0e8b11d0f600bfb0c093"
	realm := "MiniACS-CPE"

	makeSrv := func(alg string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Digest ") {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", qop="auth", nonce="%s", algorithm=%s, opaque="op123"`, realm, nonce, alg))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			p := parseDigestParams(auth[len("Digest "):])
			hashFn := func(s string) string {
				if alg == "SHA-256" {
					sum := sha256.Sum256([]byte(s))
					return hex.EncodeToString(sum[:])
				}
				sum := md5.Sum([]byte(s))
				return hex.EncodeToString(sum[:])
			}
			ha1 := hashFn(fmt.Sprintf("%s:%s:%s", user, realm, pass))
			ha2 := hashFn(fmt.Sprintf("%s:%s", r.Method, r.URL.RequestURI()))
			expected := hashFn(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, p["nc"], p["cnonce"], p["qop"], ha2))
			if p["response"] != expected {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
	}

	for _, alg := range []string{"MD5", "SHA-256"} {
		srv := makeSrv(alg)
		res, err := TriggerConnectionRequest(context.Background(), ConnReqOptions{
			URL:           srv.URL + "/acs-kick",
			Username:      user,
			Password:      pass,
			AllowedSubnet: netip.MustParsePrefix("127.0.0.0/8"),
		})
		srv.Close()
		if err != nil || res.StatusCode != http.StatusOK || res.AuthUsed != "Digest" {
			t.Fatalf("Digest %s failed: res=%+v err=%v", alg, res, err)
		}
	}

	basicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="CPE"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer basicSrv.Close()

	res, err := TriggerConnectionRequest(context.Background(), ConnReqOptions{
		URL:           basicSrv.URL + "/kick",
		Username:      user,
		Password:      pass,
		AllowedSubnet: netip.MustParsePrefix("127.0.0.0/8"),
	})
	if err != nil || res.StatusCode != http.StatusNoContent || res.AuthUsed != "Basic" {
		t.Fatalf("Basic ConnReq failed: res=%+v err=%v", res, err)
	}

	// Password-only auth (empty username) should still answer HTTP 401 Basic challenge.
	pwOnlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "" || p != pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="CPE"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer pwOnlySrv.Close()

	resPW, err := TriggerConnectionRequest(context.Background(), ConnReqOptions{
		URL:           pwOnlySrv.URL + "/kick",
		Username:      "",
		Password:      pass,
		AllowedSubnet: netip.MustParsePrefix("127.0.0.0/8"),
	})
	if err != nil || resPW.StatusCode != http.StatusOK || resPW.AuthUsed != "Basic" {
		t.Fatalf("password-only Basic ConnReq failed: res=%+v err=%v", resPW, err)
	}
}
