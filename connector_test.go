package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestWireFixture(t *testing.T) {
	data, err := os.ReadFile("../contracts/fixtures/connector-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Poll   pollReply `json:"poll"`
		Result Result    `json:"result"`
	}
	if err := strictJSON(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Poll.Version != 1 || fixture.Poll.Job == nil {
		t.Fatalf("invalid poll response: %+v", fixture.Poll)
	}
	if err := fixture.Poll.Job.validate("00000000-0000-4000-8000-000000000002", at("2026-11-28T13:00:00Z")); err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeResult(fixture.Result)
	if err != nil {
		t.Fatal(err)
	}
	var result Result
	if err := strictJSON(encoded, &result); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result, fixture.Result) || len(result.Rows) != 2 || result.Rows[0].Outcome != "failure" {
		t.Fatalf("wire result changed: %+v", result)
	}
}

func TestJobRejectsAnotherSourceExpiredReplayAndUnboundedFilters(t *testing.T) {
	now := at("2026-11-28T13:00:00Z")
	source := "00000000-0000-4000-8000-000000000002"
	job := Job{ID: "00000000-0000-4000-8000-000000000003", SourceID: source,
		ExpiresAt: now.Add(time.Minute), Filter: Filter{From: now.Add(-time.Hour), To: now}}
	if err := job.validate(source, now); err != nil {
		t.Fatal(err)
	}
	if err := job.validate("00000000-0000-4000-8000-000000000001", now); err == nil {
		t.Fatal("accepted job from different source")
	}
	if err := job.validate(source, job.ExpiresAt); err == nil {
		t.Fatal("accepted expired job")
	}
	job.Filter.From = now.Add(-8 * 24 * time.Hour)
	if err := job.validate(source, now); err == nil {
		t.Fatal("accepted job wider than 7 days")
	}
	job.Filter.From = now.Add(-time.Hour)
	job.Filter.IP = "192.0.2.0/24"
	if err := job.validate(source, now); err == nil {
		t.Fatal("accepted a subnet instead of an exact address")
	}
}

func TestPersistedReplayGuardAndProcessLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := openState(dir); err == nil {
		duplicate.close()
		t.Fatal("two connector processes acquired the same identity")
	}
	now := at("2026-11-28T13:00:00Z")
	job := Job{ID: "00000000-0000-4000-8000-000000000003", ExpiresAt: now.Add(time.Minute)}
	if err := state.claimJob(job, now); err != nil {
		t.Fatal(err)
	}
	state.close()
	restarted, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	if err := restarted.claimJob(job, now.Add(time.Second)); !errors.Is(err, errJobReplay) {
		t.Fatalf("restarted connector accepted a replay: %v", err)
	}
}

func TestEnrollmentRenewalAndAuthenticatedRequest(t *testing.T) {
	caCert, caKey, caPool := issueTestCA(t)
	source := "00000000-0000-4000-8000-000000000002"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/connector/enroll", "/v1/connector/renew":
			renewal := r.URL.Path == "/v1/connector/renew"
			if renewal != (len(r.TLS.VerifiedChains) > 0) {
				http.Error(w, "unexpected authentication state", http.StatusUnauthorized)
				return
			}
			var input struct {
				Version int    `json:"version"`
				Token   string `json:"token"`
				CSR     string `json:"csr"`
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Version != 1 ||
				(!renewal && input.Token != "test-only-bootstrap-token") || (renewal && input.Token != "") {
				http.Error(w, "unexpected request", http.StatusBadRequest)
				return
			}
			block, _ := pem.Decode([]byte(input.CSR))
			if block == nil {
				http.Error(w, "no CSR", http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil || csr.CheckSignature() != nil || csr.PublicKey.(*ecdsa.PublicKey).Params().Name != "P-256" {
				http.Error(w, "invalid CSR", http.StatusBadRequest)
				return
			}
			serial := int64(2)
			if renewal {
				serial++
			}
			leaf := x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: source},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			certificate, err := x509.CreateCertificate(rand.Reader, &leaf, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, "signing failure", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(registration{Version: 1, SourceID: source,
				Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}))})
		case "/v1/connector/poll":
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].SerialNumber.Int64() != 3 {
				http.Error(w, "wrong cert", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(pollReply{Version: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: caPool}
	server.StartTLS()
	defer server.Close()
	serverTrust := x509.NewCertPool()
	serverTrust.AddCert(server.Certificate())
	api := newClient(serverTrust, nil)
	ctx := context.Background()
	material, err := generateRegistrationMaterial()
	if err != nil {
		t.Fatal(err)
	}
	initial, err := api.register(ctx, server.URL, "test-only-bootstrap-token", "", material)
	if err != nil {
		t.Fatal(err)
	}
	state, err := openState(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	if err := state.saveIdentity(initial); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(state.dir, identityFilename))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("identity does not have mode 0600: %v, %v", info, err)
	}
	restored, err := state.loadIdentity()
	if err != nil || restored.SourceID != source {
		t.Fatalf("could not restore source identity: %v", err)
	}
	initialCert, err := restored.keyPair()
	if err != nil {
		t.Fatal(err)
	}
	authenticated := newClient(serverTrust, &initialCert)
	renewal, err := state.renewalMaterial(initialCert.Leaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := authenticated.register(ctx, server.URL, "", source, renewal)
	if err != nil {
		t.Fatal(err)
	}
	if restored.PrivateKey == renewed.PrivateKey {
		t.Fatal("renewal reused the private key")
	}
	renewedCert, err := renewed.keyPair()
	if err != nil {
		t.Fatal(err)
	}
	var reply pollReply
	rotated := newClient(serverTrust, &renewedCert)
	if err := rotated.post(ctx, server.URL, "/v1/connector/poll", []byte(`{"version":1}`), &reply); err != nil || reply.Version != 1 || reply.Job != nil {
		t.Fatalf("renewed certificate did not authenticate: %+v, %v", reply, err)
	}
}

func issueTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "connector test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	data, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, key, pool
}

func TestPendingRenewalReusesSigningRequestAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	oldLeaf := []byte("old-certificate-fingerprint-source")
	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := state.renewalMaterial(oldLeaf)
	if err != nil {
		t.Fatal(err)
	}
	state.close()
	restarted, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	retry, err := restarted.renewalMaterial(oldLeaf)
	if err != nil || first != retry {
		t.Fatalf("connector would send another CSR after restart: %v", err)
	}
	next, err := restarted.renewalMaterial([]byte("next-certificate-fingerprint-source"))
	if err != nil || next == first {
		t.Fatalf("new certificate unexpectedly reused a previous CSR: %v", err)
	}
}
