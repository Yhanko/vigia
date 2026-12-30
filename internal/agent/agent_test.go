package agent

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type staticSampler struct {
	pts []MetricPoint
}

func (s staticSampler) Sample(now time.Time) ([]MetricPoint, error) {
	out := make([]MetricPoint, len(s.pts))
	for i, p := range s.pts {
		p.OccurredAt = now.Format(time.RFC3339Nano)
		out[i] = p
	}
	return out, nil
}

func TestConfigValidationAndScrubLabels(t *testing.T) {
	t.Parallel()

	// Non-loopback HTTP MUST be rejected.
	c := Config{Endpoint: "http://vigia.example.ao", IngestKey: "vg_ing_123"}
	if err := c.Validate(); err == nil {
		t.Fatal("expected non-loopback HTTP rejected")
	}

	// Half-configured mTLS MUST be rejected.
	c2 := Config{Endpoint: "https://vigia.example.ao", IngestKey: "vg_ing_123", ClientCertFile: "/tmp/a.crt"}
	if err := c2.Validate(); err == nil {
		t.Fatal("expected partial mTLS rejected")
	}

	// Label scrubbing drops forbidden high-cardinality / sensitive keys.
	clean := ScrubLabels(map[string]string{
		"host":     "web-01",
		"region":   "luanda",
		"password": "secret",
		"email":    "u@corp.ao",
		"user_id":  "123",
	})
	if clean["host"] != "web-01" || clean["region"] != "luanda" {
		t.Fatalf("valid labels lost: %+v", clean)
	}
	if _, ok := clean["password"]; ok {
		t.Fatal("password label not scrubbed")
	}
	if _, ok := clean["email"]; ok {
		t.Fatal("email label not scrubbed")
	}
	if _, ok := clean["user_id"]; ok {
		t.Fatal("user_id label not scrubbed")
	}
}

func TestLinuxProcParsers(t *testing.T) {
	t.Parallel()

	total, idle, ok := ParseProcStat([]byte("cpu  100 20 30 800 50 0 0 0\ncpu0 50 10 15 400 25 0 0 0\n"))
	if !ok || total != 1000 || idle != 850 {
		t.Fatalf("ParseProcStat got total=%d idle=%d ok=%v", total, idle, ok)
	}

	pct, used, ok := ParseProcMeminfo([]byte("MemTotal:       1000000 kB\nMemAvailable:    250000 kB\n"))
	if !ok || pct != 75.0 || used != 750000*1024 {
		t.Fatalf("ParseProcMeminfo got pct=%v used=%d ok=%v", pct, used, ok)
	}

	l1, ok := ParseProcLoadavg([]byte("1.25 0.90 0.70 2/300 12345\n"))
	if !ok || l1 != 1.25 {
		t.Fatalf("ParseProcLoadavg got %v %v", l1, ok)
	}

	rx, tx, ok := ParseProcNetDev([]byte("Inter-| Receive | Transmit\n lo: 999 0 0 0 0 0 0 0 999 0\n eth0: 1000 1 0 0 0 0 0 0 2000 2\n"))
	if !ok || rx != 1000 || tx != 2000 {
		t.Fatalf("ParseProcNetDev got rx=%d tx=%d ok=%v", rx, tx, ok)
	}
}

func TestAgentMTLSOptionalAndBoundedQueue(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// Generate test CA, server cert (SAN 127.0.0.1), valid client cert, and rogue client cert.
	caKey, caCert, caPEM := genCA(t, "Vigia Test CA")
	srvCert := genLeafCert(t, caKey, caCert, "127.0.0.1", true)
	cliCertPEM, cliKeyPEM := genLeafCertPEM(t, caKey, caCert, "agent-host-1", false)
	rogueCAKey, rogueCACert, _ := genCA(t, "Rogue CA")
	rogueCertPEM, rogueKeyPEM := genLeafCertPEM(t, rogueCAKey, rogueCACert, "rogue-agent", false)

	caFile := filepath.Join(dir, "ca.pem")
	cliCertFile := filepath.Join(dir, "client.crt")
	cliKeyFile := filepath.Join(dir, "client.key")
	rogueCertFile := filepath.Join(dir, "rogue.crt")
	rogueKeyFile := filepath.Join(dir, "rogue.key")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(cliCertFile, cliCertPEM, 0o600)
	_ = os.WriteFile(cliKeyFile, cliKeyPEM, 0o600)
	_ = os.WriteFile(rogueCertFile, rogueCertPEM, 0o600)
	_ = os.WriteFile(rogueKeyFile, rogueKeyPEM, 0o600)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	var respStatus atomic.Int32
	respStatus.Store(http.StatusAccepted)
	var receivedBatches atomic.Int64
	var receivedPoints atomic.Int64

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer vg_ing_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		st := int(respStatus.Load())
		if st == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(st)
			return
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer func() { _ = gz.Close() }()
		var body struct {
			Metrics []MetricPoint `json:"metrics"`
		}
		if err := json.NewDecoder(gz).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedBatches.Add(1)
		receivedPoints.Add(int64(len(body.Metrics)))
		w.WriteHeader(st)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	sampler := staticSampler{pts: []MetricPoint{{
		EventID: "ag_1", Name: "host.cpu.utilization", Type: "gauge", Value: 42.5,
		Labels: map[string]string{"host": "srv-1", "password": "drop-me"},
	}}}

	// 1. Agent WITHOUT client cert MUST fail mTLS handshake.
	noCertAgent, err := New(Config{
		Endpoint: srv.URL, IngestKey: "vg_ing_test", CAFile: caFile,
	}, sampler)
	if err != nil {
		t.Fatal(err)
	}
	_ = noCertAgent.CollectOnce(time.Now())
	if _, err := noCertAgent.FlushOnce(context.Background()); err == nil {
		t.Fatal("mTLS server accepted agent without client certificate")
	}

	// 2. Agent with ROGUE CA client cert MUST fail mTLS handshake.
	rogueAgent, err := New(Config{
		Endpoint: srv.URL, IngestKey: "vg_ing_test", CAFile: caFile,
		ClientCertFile: rogueCertFile, ClientKeyFile: rogueKeyFile,
	}, sampler)
	if err != nil {
		t.Fatal(err)
	}
	_ = rogueAgent.CollectOnce(time.Now())
	if _, err := rogueAgent.FlushOnce(context.Background()); err == nil {
		t.Fatal("mTLS server accepted client certificate signed by untrusted CA")
	}

	// 3. Agent with VALID mTLS client cert succeeds, respects 429 Retry-After, and bounds queue.
	validAgent, err := New(Config{
		Endpoint: srv.URL, IngestKey: "vg_ing_test", CAFile: caFile,
		ClientCertFile: cliCertFile, ClientKeyFile: cliKeyFile, QueueSize: 2,
	}, sampler)
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue 4 batches into QueueSize=2 -> 2 dropped, 2 buffered.
	for i := 0; i < 4; i++ {
		_ = validAgent.CollectOnce(time.Now())
	}
	if validAgent.QueueLen() != 2 || validAgent.DroppedBatches.Load() != 2 {
		t.Fatalf("bounded queue mismatch: len=%d dropped=%d", validAgent.QueueLen(), validAgent.DroppedBatches.Load())
	}

	// 429 Backpressure returns RetryAfter=7s and retains queued batches.
	respStatus.Store(http.StatusTooManyRequests)
	retryAfter, err := validAgent.FlushOnce(context.Background())
	if err == nil || retryAfter != 7*time.Second || validAgent.QueueLen() != 2 {
		t.Fatalf("429 handling failed: err=%v retryAfter=%v qlen=%d", err, retryAfter, validAgent.QueueLen())
	}

	// Recover -> flushes both buffered batches cleanly over mTLS.
	respStatus.Store(http.StatusAccepted)
	if _, err := validAgent.FlushOnce(context.Background()); err != nil {
		t.Fatalf("mTLS flush failed: %v", err)
	}
	if validAgent.QueueLen() != 0 || receivedBatches.Load() != 2 || receivedPoints.Load() != 2 {
		t.Fatalf("unexpected delivery totals: qlen=%d batches=%d pts=%d", validAgent.QueueLen(), receivedBatches.Load(), receivedPoints.Load())
	}
}

func genCA(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	return key, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func genLeafCertPEM(t *testing.T, caKey *rsa.PrivateKey, caCert *x509.Certificate, cn string, isServer bool) ([]byte, []byte) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}

func genLeafCert(t *testing.T, caKey *rsa.PrivateKey, caCert *x509.Certificate, cn string, isServer bool) tls.Certificate {
	t.Helper()
	cPEM, kPEM := genLeafCertPEM(t, caKey, caCert, cn, isServer)
	cert, err := tls.X509KeyPair(cPEM, kPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
