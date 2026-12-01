package httpserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNetworkConfigDefaultsAndLAN(t *testing.T) {
	for _, test := range []struct {
		listen, base, wantListen, wantBase string
	}{
		{"", "", "127.0.0.1:8443", "https://localhost:8443"},
		{"10.0.0.5:8443", "https://10.0.0.5:8443/", "10.0.0.5:8443", "https://10.0.0.5:8443"},
		{"10.0.0.5:8443", "https://gmb2027.local:8443", "10.0.0.5:8443", "https://gmb2027.local:8443"},
		{"[fd00::5]:443", "https://gmb2027.local", "[fd00::5]:443", "https://gmb2027.local"},
	} {
		config, err := ParseNetworkConfig(test.listen, test.base)
		if err != nil {
			t.Fatal(err)
		}
		if config.ListenAddress != test.wantListen || config.BaseURL != test.wantBase {
			t.Fatalf("configuration = %+v", config)
		}
	}
}

func TestNetworkConfigRejectsUnsafeOrInconsistentOrigins(t *testing.T) {
	for _, test := range []struct{ listen, base string }{
		{":8443", "https://10.0.0.5:8443"},
		{"0.0.0.0:8443", "https://10.0.0.5:8443"},
		{"[::]:8443", "https://10.0.0.5:8443"},
		{"8.8.8.8:8443", "https://8.8.8.8:8443"},
		{"169.254.1.1:8443", "https://169.254.1.1:8443"},
		{"localhost:8443", "https://localhost:8443"},
		{"10.0.0.5:0", "https://10.0.0.5"},
		{"10.0.0.5:8443", ""},
		{"10.0.0.5:8443", "http://10.0.0.5:8443"},
		{"10.0.0.5:8443", "https://localhost:8443"},
		{"10.0.0.5:8443", "https://10.0.0.6:8443"},
		{"10.0.0.5:8443", "https://gmb.example.com:8443"},
		{"10.0.0.5:8443", "https://gmb2027.local"},
		{"10.0.0.5:8443", "https://gmb2027.local:8443/app"},
		{"10.0.0.5:8443", "https://gmb2027.local:8443?"},
		{"10.0.0.5:8443", "https://gmb2027.local:8443#reset"},
		{"10.0.0.5:8443", "https://user:password@gmb2027.local:8443"},
	} {
		if _, err := ParseNetworkConfig(test.listen, test.base); err == nil {
			t.Errorf("accepted listen %q and origin %q", test.listen, test.base)
		}
	}
}

func writeNetworkCertificate(t *testing.T, certificate *x509.Certificate) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func networkCertificate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost", "gmb2027.local"},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.5"),
		},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func TestNetworkTLSRejectsInvalidCertificates(t *testing.T) {
	config, err := ParseNetworkConfig("10.0.0.5:8443", "https://gmb2027.local:8443")
	if err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*x509.Certificate){
		"missing hostname": func(c *x509.Certificate) { c.DNSNames = []string{"localhost"} },
		"missing IP":       func(c *x509.Certificate) { c.IPAddresses = nil },
		"expired":          func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) },
		"not yet valid":    func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) },
		"wildcard":         func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "*.local") },
		"public DNS":       func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "example.com") },
		"public IP":        func(c *x509.Certificate) { c.IPAddresses = append(c.IPAddresses, net.ParseIP("8.8.8.8")) },
		"client only":      func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"CA key": func(c *x509.Certificate) {
			c.IsCA = true
			c.BasicConstraintsValid = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			certificate := networkCertificate()
			modify(certificate)
			certFile, keyFile := writeNetworkCertificate(t, certificate)
			if _, err := config.TLSConfig(certFile, keyFile); err == nil {
				t.Fatal("invalid server certificate was accepted")
			}
		})
	}
}

func TestNetworkTLSServesVerifiedHTTPS(t *testing.T) {
	certFile, keyFile := writeNetworkCertificate(t, networkCertificate())
	for _, base := range []string{"https://10.0.0.5:8443", "https://gmb2027.local:8443"} {
		config, err := ParseNetworkConfig("10.0.0.5:8443", base)
		if err != nil {
			t.Fatal(err)
		}
		tlsConfig, err := config.TLSConfig(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		application, err := New()
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(application.Handler)
		server.TLS = tlsConfig
		server.StartTLS()
		t.Cleanup(server.Close)
		client := server.Client()
		client.Timeout = 5 * time.Second
		response, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.TLS == nil || response.Header.Get("Content-Security-Policy") != contentSecurityPolicy {
			t.Fatal("verified HTTPS or existing security headers were lost")
		}
	}
}
