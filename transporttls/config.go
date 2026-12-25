// Package transporttls loads deployment-owned TLS materials for control-plane
// links. It never permits certificate verification bypasses.
package transporttls

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ClientFiles struct {
	CAFile     string
	CertFile   string
	KeyFile    string
	ServerName string
}

type ServerFiles struct {
	CertFile     string
	KeyFile      string
	ClientCAFile string
}

func (f ClientFiles) Config() (*tls.Config, error) {
	if err := validatePair(f.CertFile, f.KeyFile, "TLS 客户端证书"); err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.TrimSpace(f.ServerName)}
	if path := strings.TrimSpace(f.CAFile); path != "" {
		pem, err := readAbsolute(path, "TLS CA")
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("TLS CA 文件不包含有效证书")
		}
		config.RootCAs = pool
	}
	if strings.TrimSpace(f.CertFile) != "" {
		cert, err := tls.LoadX509KeyPair(filepath.Clean(f.CertFile), filepath.Clean(f.KeyFile))
		if err != nil {
			return nil, fmt.Errorf("加载 TLS 客户端证书: %w", err)
		}
		config.Certificates = []tls.Certificate{cert}
	}
	return config, nil
}

func (f ServerFiles) Config() (*tls.Config, error) {
	if err := validatePair(f.CertFile, f.KeyFile, "TLS 服务端证书"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(f.CertFile) == "" {
		if strings.TrimSpace(f.ClientCAFile) != "" {
			return nil, fmt.Errorf("TLS 服务端配置客户端 CA 前必须配置服务端证书")
		}
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(filepath.Clean(f.CertFile), filepath.Clean(f.KeyFile))
	if err != nil {
		return nil, fmt.Errorf("加载 TLS 服务端证书: %w", err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if path := strings.TrimSpace(f.ClientCAFile); path != "" {
		pem, err := readAbsolute(path, "TLS 客户端 CA")
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("TLS 客户端 CA 文件不包含有效证书")
		}
		config.ClientCAs = pool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return config, nil
}

func validatePair(certFile, keyFile, label string) error {
	certFile, keyFile = strings.TrimSpace(certFile), strings.TrimSpace(keyFile)
	if (certFile == "") != (keyFile == "") {
		return fmt.Errorf("%s和私钥必须同时配置", label)
	}
	for _, path := range []string{certFile, keyFile} {
		if path != "" && !filepath.IsAbs(path) {
			return fmt.Errorf("%s路径必须为绝对路径", label)
		}
	}
	return nil
}

func readAbsolute(path, label string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s路径必须为绝对路径", label)
	}
	pem, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("读取%s失败: %w", label, err)
	}
	return pem, nil
}
