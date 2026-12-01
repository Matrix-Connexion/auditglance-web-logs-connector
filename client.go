package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxReplyBytes = 32 << 10

var versionBody = []byte(`{"version":1}`)

type connectorClient struct {
	http *http.Client
}

type statusError int

func (status statusError) Error() string { return fmt.Sprintf("HTTP %d", status) }

func newClient(roots *x509.CertPool, certificate *tls.Certificate) connectorClient {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSHandshakeTimeout = 7 * time.Second
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if certificate != nil {
		transport.TLSClientConfig.Certificates = []tls.Certificate{*certificate}
	}
	return connectorClient{http: &http.Client{
		Transport: transport,
		Timeout:   40 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func strictJSON(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

func (client connectorClient) post(ctx context.Context, base string, path string, body []byte, reply any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot build connector request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if path == "/v2/connector/poll" {
		request.Header.Set("X-AuditGlance-Features", "investigations-v1, error-message-search-v1, client-ip-ranking-v1, traffic-breakdown-v1, manual-analytics-v1, case-route-details-v1")
	}
	response, err := client.http.Do(request)
	if err != nil {
		return errors.New("HTTPS connector request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return statusError(response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxReplyBytes+1))
	if err != nil || len(data) > maxReplyBytes {
		return errors.New("connector response exceeds limits or is unreadable")
	}
	if err := strictJSON(data, reply); err != nil {
		return errors.New("connector response has invalid JSON")
	}
	return nil
}

func newPrivateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

type registrationMaterial struct {
	PrivateKey string `json:"privateKey"`
	CSR        string `json:"csr"`
}

func generateRegistrationMaterial() (registrationMaterial, error) {
	key, err := newPrivateKey()
	if err != nil {
		return registrationMaterial{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "AuditGlance Web Logs Connector"},
	}, key)
	if err != nil {
		return registrationMaterial{}, err
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return registrationMaterial{}, err
	}
	return registrationMaterial{
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey})),
		CSR:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	}, nil
}

func (client connectorClient) register(ctx context.Context, base string, token string, sourceID string, material registrationMaterial) (identity, error) {
	body, err := json.Marshal(struct {
		Version int    `json:"version"`
		Token   string `json:"token,omitempty"`
		CSR     string `json:"csr"`
	}{Version: protocolVersion, Token: token, CSR: material.CSR})
	if err != nil {
		return identity{}, err
	}
	endpoint := "/v1/connector/enroll"
	if sourceID != "" {
		endpoint = "/v1/connector/renew"
	}
	var reply registration
	if err := client.post(ctx, base, endpoint, body, &reply); err != nil {
		return identity{}, err
	}
	if reply.Version != protocolVersion || !idPattern.MatchString(reply.SourceID) ||
		(sourceID != "" && reply.SourceID != sourceID) || len(reply.Certificate) > 8192 {
		return identity{}, errors.New("registration returned invalid identity metadata")
	}
	block, remaining := pem.Decode([]byte(reply.Certificate))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(remaining)) != "" {
		return identity{}, errors.New("invalid client certificate PEM")
	}
	registered := identity{SourceID: reply.SourceID, Certificate: reply.Certificate, PrivateKey: material.PrivateKey}
	certificate, err := registered.keyPair()
	if err != nil {
		return identity{}, err
	}
	now := time.Now()
	if now.Before(certificate.Leaf.NotBefore) || !now.Before(certificate.Leaf.NotAfter) {
		return identity{}, errors.New("issued certificate is outside its validity window")
	}
	return registered, nil
}

func encodeResult(result any) ([]byte, error) {
	data, err := json.Marshal(result)
	if err != nil || len(data) <= investigationWireLimit {
		return data, err
	}
	// Older protocols express truncation through matched versus the returned
	// row count. Keep all aggregate and coverage fields in their original shape.
	switch value := result.(type) {
	case Result:
		rows := value.Rows
		n := largestPrefix(len(rows), func(n int) bool {
			value.Rows = rows[:n]
			return encodedWithin(value, investigationWireLimit)
		})
		value.Rows = rows[:n]
		return json.Marshal(value)
	case v2Result:
		rows := value.Rows
		n := largestPrefix(len(rows), func(n int) bool {
			value.Rows = rows[:n]
			return encodedWithin(value, investigationWireLimit)
		})
		value.Rows = rows[:n]
		return json.Marshal(value)
	}
	return nil, errors.New("connector result exceeds its wire budget")
}
