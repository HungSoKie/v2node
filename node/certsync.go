package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
)

const (
	certSyncInterval = time.Hour

	// Limits for the sync that runs before the inbounds are added, so that a
	// slow panel cannot hold up the start for long.
	startCertSyncTimeout  = 30 * time.Second
	startCertSyncParallel = 8
)

// certFilesMu serializes updates of certificate files. Several nodes can share
// one certificate path, and the certificate and key must be replaced together.
var certFilesMu sync.Mutex

// usesPanelCert reports whether the node's certificate files come from the panel.
func (c *Controller) usesPanelCert() bool {
	return c.info != nil && c.info.Security == panel.Tls &&
		c.info.Common.CertInfo != nil && c.info.Common.CertInfo.CertMode == "file"
}

func syncCertsBeforeStart(controllers []*Controller) {
	ctx, cancel := context.WithTimeout(context.Background(), startCertSyncTimeout)
	defer cancel()
	slots := make(chan struct{}, startCertSyncParallel)
	var wg sync.WaitGroup
	for _, c := range controllers {
		if !c.usesPanelCert() {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			c.syncCert(ctx)
		}()
	}
	wg.Wait()
}

// startCertSync keeps the certificate files up to date until stopCertSync is
// called. It does not use task.Task, which reloads every node when a run times
// out; xray-core picks up changed files on its own.
func (c *Controller) startCertSync(interval time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.stopCertSync = func() {
		cancel()
		<-done
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.syncCert(ctx)
			}
		}
	}()
}

// syncCert downloads the certificate once. Any failure is only logged, and the
// existing files stay in place.
func (c *Controller) syncCert(ctx context.Context) {
	logger := log.WithField("tag", c.info.Tag)
	cert, key, err := c.apiClient.FetchNodeCertificate(ctx)
	if errors.Is(err, context.Canceled) {
		return
	}
	updated := false
	if err == nil {
		updated, err = updateCertFiles(c.info.Common.CertInfo.CertFile, c.info.Common.CertInfo.KeyFile, cert, key)
	}
	if err != nil {
		logger.WithField("err", err).Warn("Sync panel certificate failed, keeping the existing files")
		return
	}
	if updated {
		logger.Info("Certificate files updated from panel, xray-core will reload them")
	}
}

// updateCertFiles replaces the files if cert and key form a valid pair that
// differs from what is on disk.
func updateCertFiles(certFile, keyFile string, cert, key []byte) (bool, error) {
	if certFile == "" || keyFile == "" {
		return false, errors.New("certificate or key path is empty")
	}
	if len(bytes.TrimSpace(cert)) == 0 || len(bytes.TrimSpace(key)) == 0 {
		return false, errors.New("panel returned no certificate")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return false, fmt.Errorf("invalid certificate pair: %w", err)
	}

	certFilesMu.Lock()
	defer certFilesMu.Unlock()

	oldCert, err := readIfExists(certFile)
	if err != nil {
		return false, err
	}
	oldKey, err := readIfExists(keyFile)
	if err != nil {
		return false, err
	}
	if bytes.Equal(cert, oldCert) && bytes.Equal(key, oldKey) {
		return false, nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("invalid certificate: %w", err)
	}
	if time.Now().After(leaf.NotAfter) && len(oldCert) > 0 && len(oldKey) > 0 {
		return false, errors.New("panel certificate has expired")
	}
	if err := replaceCertFiles(certFile, keyFile, cert, key, oldKey); err != nil {
		return false, err
	}
	return true, nil
}

func readIfExists(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// replaceCertFiles writes both files completely before renaming either of them.
// xray-core stops watching a certificate for good once a read fails, so the
// paths must never be missing or half written.
func replaceCertFiles(certFile, keyFile string, cert, key, oldKey []byte) error {
	certTmp, err := writeTempFile(certFile, cert, 0o644)
	if err != nil {
		return err
	}
	defer os.Remove(certTmp)
	keyTmp, err := writeTempFile(keyFile, key, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(keyTmp)

	if err := os.Rename(keyTmp, keyFile); err != nil {
		return err
	}
	if err := os.Rename(certTmp, certFile); err != nil {
		// Put the old key back so that it still matches the certificate.
		if len(oldKey) > 0 {
			if oldTmp, restoreErr := writeTempFile(keyFile, oldKey, 0o600); restoreErr == nil {
				defer os.Remove(oldTmp)
				_ = os.Rename(oldTmp, keyFile)
			}
		}
		return err
	}
	return nil
}

func writeTempFile(target string, data []byte, perm os.FileMode) (name string, err error) {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, filepath.Base(target)+".tmp-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		return "", err
	}
	return f.Name(), f.Sync()
}
