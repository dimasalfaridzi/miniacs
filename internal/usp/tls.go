package usp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// TLSOptions configures either auto-generated local lab CA/server certificates
// or operator-supplied custom PEM certificates for USP MTPs.
type TLSOptions struct {
	Enabled           bool
	Mode              string // "auto" or "custom"
	CertPath          string
	KeyPath           string
	CAPath            string
	RequireClientCert bool
	LocalIP           string
	Hostnames         []string
	CertDir           string
}

// CertInfo summarizes active TLS certificate metadata for display and export.
type CertInfo struct {
	Mode        string
	Subject     string
	Issuer      string
	SANs        []string
	NotAfter    time.Time
	Fingerprint string
	CAPEMPath   string
	CertPEMPath string
}

// DefaultCertDir returns %APPDATA%\MiniACS\certs on Windows (or ~/.config/MiniACS/certs).
func DefaultCertDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "MiniACS", "certs"), nil
}

// LoadOrGenerateTLSConfig loads a custom certificate/key/CA bundle or generates/reuses
// a local ECDSA P-256 Lab Root CA and server leaf certificate with matching SANs.
func LoadOrGenerateTLSConfig(opts TLSOptions) (*tls.Config, CertInfo, error) {
	if !opts.Enabled {
		return nil, CertInfo{}, nil
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "auto"
	}

	switch mode {
	case "custom":
		return loadCustomTLSConfig(opts)
	case "auto":
		return ensureAutoTLSConfig(opts)
	default:
		return nil, CertInfo{}, fmt.Errorf("unsupported USP TLS mode %q", opts.Mode)
	}
}

func loadCustomTLSConfig(opts TLSOptions) (*tls.Config, CertInfo, error) {
	certPath := strings.TrimSpace(opts.CertPath)
	keyPath := strings.TrimSpace(opts.KeyPath)
	if certPath == "" {
		return nil, CertInfo{}, errors.New("custom TLS certificate path is required")
	}
	if keyPath == "" {
		keyPath = certPath
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, CertInfo{}, fmt.Errorf("load custom TLS keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, CertInfo{}, errors.New("custom certificate file contained no certificates")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, CertInfo{}, fmt.Errorf("parse custom leaf certificate: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	}

	caPath := strings.TrimSpace(opts.CAPath)
	if caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, CertInfo{}, fmt.Errorf("read custom CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, CertInfo{}, errors.New("custom CA file contained no valid PEM certificates")
		}
		tlsCfg.ClientCAs = pool
		if opts.RequireClientCert {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if opts.RequireClientCert {
		tlsCfg.ClientAuth = tls.RequestClientCert
	}

	info := summarizeLeaf(leaf, "custom", caPath, certPath)
	return tlsCfg, info, nil
}

func ensureAutoTLSConfig(opts TLSOptions) (*tls.Config, CertInfo, error) {
	certDir := strings.TrimSpace(opts.CertDir)
	if certDir == "" {
		var err error
		certDir, err = DefaultCertDir()
		if err != nil {
			return nil, CertInfo{}, fmt.Errorf("resolve USP cert dir: %w", err)
		}
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return nil, CertInfo{}, fmt.Errorf("create USP cert dir: %w", err)
	}

	caCertPath := filepath.Join(certDir, "miniacs-usp-ca.crt")
	caKeyPath := filepath.Join(certDir, "miniacs-usp-ca.key")
	srvCertPath := filepath.Join(certDir, "miniacs-usp-server.crt")
	srvKeyPath := filepath.Join(certDir, "miniacs-usp-server.key")

	caCert, caKey, caPEM, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		return nil, CertInfo{}, err
	}

	wantIPs, wantDNS := buildSANLists(opts.LocalIP, opts.Hostnames)
	var pair tls.Certificate
	var leaf *x509.Certificate

	if existingPair, loadErr := tls.LoadX509KeyPair(srvCertPath, srvKeyPath); loadErr == nil && len(existingPair.Certificate) > 0 {
		if parsed, parseErr := x509.ParseCertificate(existingPair.Certificate[0]); parseErr == nil {
			if time.Now().Add(7*24*time.Hour).Before(parsed.NotAfter) && certHasSANs(parsed, wantIPs, wantDNS) {
				if _, verifyErr := parsed.Verify(x509.VerifyOptions{
					Roots: caPoolFromCert(caCert),
				}); verifyErr == nil {
					pair = existingPair
					leaf = parsed
				}
			}
		}
	}

	if leaf == nil {
		pair, leaf, err = createLeafCert(caCert, caKey, wantIPs, wantDNS, srvCertPath, srvKeyPath)
		if err != nil {
			return nil, CertInfo{}, err
		}
	}

	pool := x509.NewCertPool()
	_ = pool.AppendCertsFromPEM(caPEM)
	if customCA := strings.TrimSpace(opts.CAPath); customCA != "" {
		if extra, err := os.ReadFile(customCA); err == nil {
			_ = pool.AppendCertsFromPEM(extra)
		}
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
	if opts.RequireClientCert {
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, summarizeLeaf(leaf, "auto", caCertPath, srvCertPath), nil
}

func loadOrCreateCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if cPEM, err1 := os.ReadFile(certPath); err1 == nil {
		if kPEM, err2 := os.ReadFile(keyPath); err2 == nil {
			if pair, err3 := tls.X509KeyPair(cPEM, kPEM); err3 == nil && len(pair.Certificate) > 0 {
				if cert, err4 := x509.ParseCertificate(pair.Certificate[0]); err4 == nil {
					if key, ok := pair.PrivateKey.(*ecdsa.PrivateKey); ok && time.Now().Add(30*24*time.Hour).Before(cert.NotAfter) {
						return cert, key, cPEM, nil
					}
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "MiniACS Lab Root CA",
			Organization: []string{"MiniACS Lab"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})

	if err := os.WriteFile(certPath, cPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	if err := os.WriteFile(keyPath, kPEM, 0o600); err != nil {
		return nil, nil, nil, err
	}
	return cert, priv, cPEM, nil
}

func createLeafCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, ips []net.IP, dnsNames []string, certPath, keyPath string) (tls.Certificate, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	cn := "acs.miniacs.lab"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"MiniACS Lab"},
		},
		NotBefore:   time.Now().Add(-1 * time.Hour),
		NotAfter:    time.Now().Add(2 * 365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: ips,
		DNSNames:    dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("sign leaf cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})

	if err := os.WriteFile(certPath, cPEM, 0o644); err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := os.WriteFile(keyPath, kPEM, 0o600); err != nil {
		return tls.Certificate{}, nil, err
	}
	pair, err := tls.X509KeyPair(cPEM, kPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return pair, leaf, nil
}

func buildSANLists(localIP string, hostnames []string) ([]net.IP, []string) {
	ipSeen := map[string]net.IP{}
	if a, err := netip.ParseAddr(strings.TrimSpace(localIP)); err == nil && a.Is4() {
		ipSeen[a.String()] = net.IP(a.AsSlice())
	}
	ipSeen["127.0.0.1"] = net.ParseIP("127.0.0.1")

	ips := make([]net.IP, 0, len(ipSeen))
	for _, ip := range ipSeen {
		ips = append(ips, ip)
	}

	dnsSeen := map[string]struct{}{"localhost": {}}
	for _, h := range hostnames {
		h = strings.TrimSpace(strings.TrimSuffix(h, "."))
		if h != "" {
			dnsSeen[strings.ToLower(h)] = struct{}{}
		}
	}
	dnsList := make([]string, 0, len(dnsSeen))
	for d := range dnsSeen {
		dnsList = append(dnsList, d)
	}
	sort.Strings(dnsList)
	return ips, dnsList
}

func certHasSANs(cert *x509.Certificate, wantIPs []net.IP, wantDNS []string) bool {
	haveIP := make(map[string]bool, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		haveIP[ip.String()] = true
	}
	for _, w := range wantIPs {
		if !haveIP[w.String()] {
			return false
		}
	}
	haveDNS := make(map[string]bool, len(cert.DNSNames))
	for _, d := range cert.DNSNames {
		haveDNS[strings.ToLower(d)] = true
	}
	for _, w := range wantDNS {
		if !haveDNS[strings.ToLower(w)] {
			return false
		}
	}
	return true
}

func caPoolFromCert(cert *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}

func summarizeLeaf(leaf *x509.Certificate, mode, caPath, certPath string) CertInfo {
	sum := sha256.Sum256(leaf.Raw)
	var sans []string
	for _, d := range leaf.DNSNames {
		sans = append(sans, "DNS:"+d)
	}
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, "IP:"+ip.String())
	}
	return CertInfo{
		Mode:        mode,
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		SANs:        sans,
		NotAfter:    leaf.NotAfter,
		Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:8])),
		CAPEMPath:   caPath,
		CertPEMPath: certPath,
	}
}
