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
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type mtlsTransport struct {
	registry string
	normal   *http.Transport
	secure   *http.Transport
}

func newMTLSTransport(
	base *http.Transport,
	registry, certFile, keyFile string,
) (http.RoundTripper, error) {
	if registry == "" || certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("mTLS requires registry, certificate and key")
	}

	if base.TLSClientConfig != nil && base.TLSClientConfig.InsecureSkipVerify {
		return nil, fmt.Errorf("mTLS cannot be combined with insecure TLS")
	}
	u, err := url.Parse("https://" + registry)
	if err != nil || u.Host != registry ||
		u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" ||
		strings.ContainsAny(registry, " \t\r\n/#?") {
		return nil, fmt.Errorf("invalid mTLS registry host")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading mTLS certificate: %w", err)
	}

	secure := base.Clone()
	if secure.TLSClientConfig == nil {
		secure.TLSClientConfig = &tls.Config{}
	}

	secure.TLSClientConfig.Certificates = []tls.Certificate{cert}

	return &mtlsTransport{
		registry: registry,
		normal:   base,
		secure:   secure,
	}, nil
}

func (t *mtlsTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.EqualFold(r.URL.Host, t.registry) {
		if r.URL.Scheme != "https" {
			return nil, fmt.Errorf("mTLS requires HTTPS")
		}
		return t.secure.RoundTrip(r)
	}

	return t.normal.RoundTrip(r)
}
