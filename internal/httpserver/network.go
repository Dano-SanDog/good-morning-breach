package httpserver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var localHostname = regexp.MustCompile(`(?i)^(localhost|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+local)$`)

type NetworkConfig struct {
	ListenAddress string
	BaseURL       string
}

// ParseNetworkConfig keeps loopback as the default. LAN access requires an
// explicit private interface address and a canonical HTTPS URL for reset links.
func ParseNetworkConfig(listenAddress, baseURL string) (NetworkConfig, error) {
	if listenAddress == "" {
		listenAddress = "127.0.0.1:8443"
	}
	address, err := netip.ParseAddrPort(listenAddress)
	if err != nil || address.Port() == 0 || !localAddress(address.Addr()) || address.Addr().Zone() != "" {
		return NetworkConfig{}, errors.New("GB_LISTEN_ADDR must specify a loopback or private IP address and a nonzero port; wildcard and public listeners are not allowed")
	}
	port := strconv.Itoa(int(address.Port()))
	if baseURL == "" {
		if !address.Addr().IsLoopback() {
			return NetworkConfig{}, errors.New("GB_BASE_URL is required for LAN access")
		}
		baseURL = "https://" + net.JoinHostPort("localhost", port)
	}
	origin, err := url.Parse(baseURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Opaque != "" || (origin.Path != "" && origin.Path != "/") ||
		strings.ContainsAny(baseURL, "?#") || !localHost(origin.Hostname()) {
		return NetworkConfig{}, errors.New("GB_BASE_URL must be an HTTPS origin with a private IP or .local hostname, without credentials, path, query, or fragment")
	}
	originPort := origin.Port()
	if originPort == "" {
		originPort = "443"
	}
	if originPort != port {
		return NetworkConfig{}, errors.New("GB_BASE_URL port must match GB_LISTEN_ADDR")
	}
	if ip, err := netip.ParseAddr(origin.Hostname()); err == nil {
		if ip.Unmap() != address.Addr().Unmap() {
			return NetworkConfig{}, errors.New("GB_BASE_URL IP must match GB_LISTEN_ADDR")
		}
	} else if strings.EqualFold(origin.Hostname(), "localhost") && !address.Addr().IsLoopback() {
		return NetworkConfig{}, errors.New("GB_BASE_URL cannot use localhost with a LAN listener")
	}
	origin.Path = ""
	return NetworkConfig{ListenAddress: address.String(), BaseURL: origin.String()}, nil
}

func localAddress(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsPrivate()
}

func localHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return localAddress(address) && address.Zone() == ""
	}
	return len(host) <= 253 && localHostname.MatchString(host)
}

// TLSConfig validates and retains the exact keypair that will be served.
// Client devices must independently trust its issuing private CA.
func (config NetworkConfig) TLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if err := ValidatePrivateKeyFile(keyFile); err != nil {
		return nil, err
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load HTTPS certificate and key: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse HTTPS certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.IsCA {
		return nil, errors.New("HTTPS certificate must be a currently valid server certificate, not a CA certificate")
	}
	serverAuth := len(leaf.ExtKeyUsage) == 0
	for _, usage := range leaf.ExtKeyUsage {
		serverAuth = serverAuth || usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny
	}
	if !serverAuth {
		return nil, errors.New("HTTPS certificate does not permit server authentication")
	}
	for _, host := range leaf.DNSNames {
		if !localHost(host) {
			return nil, errors.New("HTTPS certificate may cover only localhost, .local hostnames, and private IP addresses")
		}
	}
	for _, ip := range leaf.IPAddresses {
		address, ok := netip.AddrFromSlice(ip)
		if !ok || !localAddress(address) {
			return nil, errors.New("HTTPS certificate contains a non-local IP address")
		}
	}
	origin, err := url.Parse(config.BaseURL)
	if err != nil {
		return nil, errors.New("invalid HTTPS base URL")
	}
	address, err := netip.ParseAddrPort(config.ListenAddress)
	if err != nil {
		return nil, errors.New("invalid HTTPS listen address")
	}
	for _, host := range []string{origin.Hostname(), address.Addr().String()} {
		if err := leaf.VerifyHostname(host); err != nil {
			return nil, fmt.Errorf("HTTPS certificate must cover the base URL hostname and listening IP: %w", err)
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, nil
}
