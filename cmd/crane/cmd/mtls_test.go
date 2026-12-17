// Copyright 2026 Google LLC All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMTLSInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name     string
		registry string
		cert     string
		key      string
	}{
		{"missing registry", "", "client.crt", "client.key"},
		{"missing certificate", "localhost", "", "client.key"},
		{"missing key", "localhost", "client.crt", ""},
		{"invalid registry", "https://localhost", "client.crt", "client.key"},
		{"missing files", "localhost", "missing.crt", "missing.key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newMTLSTransport(
				&http.Transport{},
				tt.registry, tt.cert, tt.key,
			)
			if err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}

func TestMTLSRejectsInsecureTLS(t *testing.T) {
	base := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	_, err := newMTLSTransport(
		base, "localhost", "client.crt", "client.key",
	)
	if err == nil {
		t.Fatal("expected insecure TLS to be rejected")
	}
}

func TestMTLSConnection(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &key.PublicKey, key,
	)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")

	if err := os.WriteFile(certFile, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der},
	), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(keyFile, pem.EncodeToMemory(
		&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER},
	), 0600); err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	server := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) == 0 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"repositories":["test"]}`))
		}),
	)

	server.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}
	server.StartTLS()
	defer server.Close()

	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	base := server.Client().Transport.(*http.Transport)
	otherTLS := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) != 0 {
				t.Error("client certificate leaked to another registry")
			}
			w.WriteHeader(http.StatusOK)
		}),
	)
	otherTLS.TLS = &tls.Config{
		ClientAuth: tls.RequestClientCert,
		ClientCAs:  pool,
	}
	otherTLS.StartTLS()
	defer otherTLS.Close()

	base.TLSClientConfig.RootCAs.AddCert(otherTLS.Certificate())

	rt, err := newMTLSTransport(base, u.Host, certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Transport: rt}

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	other := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	)
	defer other.Close()

	resp2, err := client.Get(other.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp2.StatusCode)
	}

	resp3, err := client.Get("http://" + u.Host)
	if err == nil {
		resp3.Body.Close()
		t.Fatal("expected HTTP connection to be rejected")
	}
	resp4, err := client.Get(otherTLS.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp4.Body.Close()
	if resp4.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp4.StatusCode)
	}
	resp5, err := server.Client().Get(server.URL)
	if err == nil {
		resp5.Body.Close()
		t.Fatal("expected connection without client certificate to fail")
	}
	if runtime.GOOS != "linux" {
		return
	}

	caFile := filepath.Join(dir, "server-ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw},
	), 0600); err != nil {
		t.Fatal(err)
	}

	binary := filepath.Join(dir, "crane")
	build := exec.Command("go", "build", "-o", binary, "..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, output)
	}

	command := exec.Command(binary,
		"catalog", u.Host,
		"--mtls-registry", u.Host,
		"--mtls-certificate", certFile,
		"--mtls-key", keyFile,
	)
	command.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile)

	output, err := command.Output()
	if err != nil {
		t.Fatalf("CLI failed: %v", err)
	}
	if strings.TrimSpace(string(output)) != "test" {
		t.Fatalf("unexpected catalog output: %q", output)
	}

}

func TestMTLSCLIInvalidConfiguration(t *testing.T) {
	cmd := New("crane", "test", nil)
	cmd.SetArgs([]string{"catalog", "localhost", "--mtls-registry", "localhost"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "mTLS requires registry, certificate and key") {
		t.Fatalf("unexpected error: %v", err)
	}
}
