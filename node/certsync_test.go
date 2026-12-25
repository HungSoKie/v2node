package node

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

type testPair struct{ cert, key []byte }

func newPair(t *testing.T, name string, validFor time.Duration) testPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{"node.example.com"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(validFor),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return testPair{
		cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

func certHandler(pair testPair) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.Method != http.MethodGet || !strings.Contains(r.UserAgent(), "v2node") ||
			query.Get("act") != "nodecert" || query.Get("node_type") != "v2node" ||
			query.Get("node_id") == "" || query.Get("token") != testToken {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"cert": string(pair.cert), "key": string(pair.key)})
	}
}

func (p *fakePanel) setCerts(handler http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.certs = handler
}

func (p *fakePanel) serveCerts(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	handler := p.certs
	p.mu.Unlock()
	handler(w, r)
}

func tlsNodeConfig(t *testing.T, dir string) map[string]any {
	return map[string]any{
		"protocol":         "trojan",
		"listen_ip":        "127.0.0.1",
		"server_port":      freePort(t),
		"network":          "tcp",
		"network_settings": map[string]any{},
		"base_config":      map[string]any{"push_interval": 3600, "pull_interval": 3600},
		"tls":              1,
		"tls_settings": map[string]any{
			"server_name": "node.example.com",
			"cert_mode":   "file",
			"cert_file":   filepath.Join(dir, "fullchain.crt"),
			"key_file":    filepath.Join(dir, "private.pem"),
		},
	}
}

func assertFiles(t *testing.T, dir string, want testPair) {
	t.Helper()
	cert, err := os.ReadFile(filepath.Join(dir, "fullchain.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "private.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert, want.cert) || !bytes.Equal(key, want.key) {
		t.Error("files do not hold the expected pair")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("temporary files were left behind: %v", entries)
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	var buffer bytes.Buffer
	log.SetOutput(&buffer)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buffer
}

func TestCertSync(t *testing.T) {
	first := newPair(t, "first", 24*time.Hour)
	second := newPair(t, "second", 24*time.Hour)
	expired := newPair(t, "expired", -time.Hour)

	dir := filepath.Join(t.TempDir(), "node.example.com") // does not exist yet
	p := newFakePanel(t, tlsNodeConfig(t, dir))
	p.setCerts(certHandler(first))

	// The inbound only starts if the pair was downloaded beforehand.
	n, server := startNodes(t, p, 1)
	c := n.controllers[0]
	assertFiles(t, dir, first)
	info, err := os.Stat(filepath.Join(dir, "private.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v", info.Mode().Perm())
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(c.info.Common.ServerPort))
	conn, err := tls.Dial("tcp", address, &tls.Config{ServerName: "node.example.com", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if name := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; name != "first" {
		t.Errorf("inbound serves %q", name)
	}
	conn.Close()

	// Unchanged content must not be written again.
	c.syncCert(t.Context())
	again, err := os.Stat(filepath.Join(dir, "private.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(info, again) || !info.ModTime().Equal(again.ModTime()) {
		t.Error("unchanged key was rewritten")
	}

	raw := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	for name, handler := range map[string]http.HandlerFunc{
		"mismatched pair": certHandler(testPair{second.cert, first.key}),
		"expired":         certHandler(expired),
		"empty":           certHandler(testPair{}),
		"null":            raw(200, `{"cert":null,"key":null}`),
		"no body":         raw(200, ""),
		"not json":        raw(200, string(second.key)),
		"wrong type":      raw(200, `{"cert":`+strconv.Quote(string(second.cert))+`,"key":["`+testToken+`"]}`),
		"error status":    raw(500, string(second.key)),
		"forbidden":       raw(403, `{"message":"token is error"}`),
		"aborted":         func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"redirect loop": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.String(), http.StatusFound)
		},
		"bad redirect": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://%zz/?"+r.URL.RawQuery)
			w.WriteHeader(http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			output := captureLog(t)
			p.setCerts(handler)
			c.syncCert(t.Context())
			assertFiles(t, dir, first)
			assertLogged(t, output.String(), "keeping the existing files")
		})
	}

	p.setCerts(certHandler(second))
	output := captureLog(t)
	c.syncCert(t.Context())
	assertFiles(t, dir, second)
	assertLogged(t, output.String(), "Certificate files updated")

	select {
	case <-server.ReloadCh:
		t.Error("certificate sync triggered a reload")
	default:
	}
}

func assertLogged(t *testing.T, output, want string) {
	t.Helper()
	if !strings.Contains(output, want) {
		t.Errorf("log lacks %q: %s", want, output)
	}
	for _, secret := range []string{testToken, "token=", "PRIVATE KEY"} {
		// tls reports the PEM type it was looking for, which is not a secret.
		if strings.Contains(strings.ReplaceAll(output, `"PRIVATE KEY"`, ""), secret) {
			t.Errorf("log contains %q: %s", secret, output)
		}
	}
}

func TestCertSyncPanelUnreachable(t *testing.T) {
	pair := newPair(t, "first", 24*time.Hour)
	dir := t.TempDir()
	p := newFakePanel(t, tlsNodeConfig(t, dir))
	p.setCerts(certHandler(pair))
	n, _ := startNodes(t, p, 1)
	p.Server.Close()
	output := captureLog(t)
	n.controllers[0].syncCert(t.Context())
	assertFiles(t, dir, pair)
	assertLogged(t, output.String(), "keeping the existing files")
}

func TestCertSyncTicksAndStops(t *testing.T) {
	first := newPair(t, "first", 24*time.Hour)
	second := newPair(t, "second", 24*time.Hour)
	dir := t.TempDir()
	p := newFakePanel(t, tlsNodeConfig(t, dir))
	p.setCerts(certHandler(first))
	n, _ := startNodes(t, p, 1)
	c := n.controllers[0]
	c.stopCertSync()

	p.setCerts(certHandler(second))
	c.startCertSync(10 * time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for {
		key, _ := os.ReadFile(filepath.Join(dir, "private.pem"))
		cert, _ := os.ReadFile(filepath.Join(dir, "fullchain.crt"))
		if bytes.Equal(key, second.key) && bytes.Equal(cert, second.cert) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("certificate was not updated")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A hanging panel must not delay stopping.
	hanging := make(chan struct{}, 1)
	p.setCerts(func(_ http.ResponseWriter, r *http.Request) {
		hanging <- struct{}{}
		<-r.Context().Done()
	})
	<-hanging
	started := time.Now()
	c.stopCertSync()
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("stopping took %v", elapsed)
	}
}

// Several nodes update the same path while a reader checks, like xray-core
// does, that the files are always present and complete.
func TestCertSyncSharedPath(t *testing.T) {
	pairs := []testPair{newPair(t, "a", 24*time.Hour), newPair(t, "b", 24*time.Hour)}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "fullchain.crt"), filepath.Join(dir, "private.pem")
	if _, err := updateCertFiles(certFile, keyFile, pairs[0].cert, pairs[0].key); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var reader, writers sync.WaitGroup
	reader.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			cert, certErr := os.ReadFile(certFile)
			key, keyErr := os.ReadFile(keyFile)
			if certErr != nil || keyErr != nil {
				t.Errorf("read failed: %v %v", certErr, keyErr)
				return
			}
			if !bytes.Equal(cert, pairs[0].cert) && !bytes.Equal(cert, pairs[1].cert) ||
				!bytes.Equal(key, pairs[0].key) && !bytes.Equal(key, pairs[1].key) {
				t.Error("read a partial file")
				return
			}
		}
	})
	for i := range 8 {
		writers.Go(func() {
			for j := range 25 {
				pair := pairs[(i+j)%2]
				if _, err := updateCertFiles(certFile, keyFile, pair.cert, pair.key); err != nil {
					t.Error(err)
				}
			}
		})
	}
	writers.Wait()
	close(stop)
	reader.Wait()

	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		t.Errorf("final pair does not match: %v", err)
	}
}

// Without a local pair and without one from the panel, starting fails as before.
func TestStartWithoutCertificate(t *testing.T) {
	p := newFakePanel(t, tlsNodeConfig(t, t.TempDir()))
	p.setCerts(certHandler(testPair{}))
	if _, _, err := tryStartNodes(t, p, 1); err == nil {
		t.Error("node started without a certificate")
	}
}
