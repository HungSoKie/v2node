package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	coreConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func writeTestCert(t *testing.T, certFile, keyFile, org string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{org}},
		DNSNames:     []string{"reload.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file+".tmp", pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(file+".tmp", file); err != nil {
			t.Fatal(err)
		}
	}
}

func servedOrg(t *testing.T, c *gotls.Config) string {
	t.Helper()
	cert, err := c.GetCertificate(&gotls.ClientHelloInfo{ServerName: "reload.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return cert.Leaf.Subject.Organization[0]
}

// The XHTTP listener calls GetTLSConfig twice on the same settings and serves
// from the second result.
func TestBothTLSConfigsReloadCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, certFile, keyFile, "old")
	alwaysReloadCert(certFile, keyFile)

	built, err := (&coreConf.TLSConfig{Certs: []*coreConf.TLSCertConfig{
		{CertFile: certFile, KeyFile: keyFile, OcspStapling: 1},
	}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	config := built.(*tls.Config)
	first, second := config.GetTLSConfig(), config.GetTLSConfig()
	if a, b := servedOrg(t, first), servedOrg(t, second); a != "old" || b != "old" {
		t.Fatalf("before the change: %s, %s", a, b)
	}

	writeTestCert(t, certFile, keyFile, "new")
	deadline := time.Now().Add(8 * time.Second)
	for servedOrg(t, first) != "new" || servedOrg(t, second) != "new" {
		if time.Now().After(deadline) {
			t.Fatalf("still serving %s, %s", servedOrg(t, first), servedOrg(t, second))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPadCertKeepsLengthAndPair(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, certFile, keyFile, "a rather long organization name")
	cert, _ := os.ReadFile(certFile)
	key, _ := os.ReadFile(keyFile)
	p1, p2 := padCert(cert), padCert(cert)
	if string(p1) == string(p2) || len(p1) != paddedCertSize || len(p2) != len(padCert(key)) {
		t.Fatalf("lengths %d %d", len(p1), len(p2))
	}
	if _, err := gotls.X509KeyPair(p1, padCert(key)); err != nil {
		t.Fatal(err)
	}
	if n := len(padCert(make([]byte, paddedCertSize))); n != 2*paddedCertSize {
		t.Fatalf("large file padded to %d", n)
	}
}
