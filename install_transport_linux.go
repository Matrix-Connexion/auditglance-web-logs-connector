package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"time"
)

func probeHostedTransport(config Config, roots *x509.CertPool, output io.Writer) error {
	enrollment := probeHTTPS(roots, nil, config.APIBase, "/v1/connector/enroll")
	if enrollment == nil {
		fmt.Fprintln(output, "Enrollment HTTPS endpoint is reachable.")
	} else {
		fmt.Fprintln(output, "Enrollment HTTPS endpoint could not be reached with the configured CA.")
	}
	blob, err := readPrivate(filepath.Join(config.StateDir, identityFilename), maxReplyBytes)
	var registered identity
	if err != nil || strictJSON(blob, &registered) != nil {
		return errors.Join(enrollment, errors.New("the connector's local identity is unavailable"))
	}
	certificate, err := registered.keyPair()
	if err != nil {
		return errors.Join(enrollment, err)
	}
	now := time.Now()
	if now.Before(certificate.Leaf.NotBefore) || !now.Before(certificate.Leaf.NotAfter) {
		return errors.Join(enrollment, errors.New("the connector's local certificate is outside its validity window"))
	}
	connector := probeHTTPS(roots, &certificate, config.ConnectorBase, "/v2/connector/poll")
	if connector == nil {
		fmt.Fprintln(output, "Connector HTTPS endpoint is reachable with the local client identity configured.")
	} else {
		fmt.Fprintln(output, "Connector HTTPS endpoint could not be reached with the configured CA and client identity.")
	}
	return errors.Join(enrollment, connector)
}

func probeHTTPS(roots *x509.CertPool, certificate *tls.Certificate, base, endpoint string) error {
	client := newClient(roots, certificate)
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, base+endpoint, nil)
	if err != nil {
		return errors.New("cannot prepare HTTPS connectivity check")
	}
	response, err := client.http.Do(request)
	if err != nil {
		return errors.New("HTTPS connectivity check failed")
	}
	response.Body.Close()
	return nil
}
