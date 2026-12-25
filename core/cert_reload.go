package core

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/platform/filesystem"
)

// The XHTTP listener in xray-core builds two TLS configs from one certificate
// entry and uses only the second one. Both watch the files, but they share the
// "last seen" content: the first one to notice a change records it, and the
// other one then sees nothing new and keeps serving the old certificate.
//
// For the certificate files of those inbounds, every read therefore returns
// slightly different content, so that both configs reload on each check. The
// difference is text after the last PEM block, which PEM parsers ignore.

// paddedCertSize is the size that padded files are rounded up to. The two
// watchers access the shared content without a lock, so its length should stay
// the same when a certificate is replaced.
const paddedCertSize = 32 << 10

var (
	alwaysReloadPaths sync.Map
	certReadCount     atomic.Uint64
)

func init() {
	next := filesystem.NewFileReader
	filesystem.NewFileReader = func(path string) (io.ReadCloser, error) {
		r, err := next(path)
		if err != nil {
			return nil, err
		}
		if _, ok := alwaysReloadPaths.Load(path); !ok {
			return r, nil
		}
		defer r.Close()
		data, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(padCert(data))), nil
	}
}

func padCert(data []byte) []byte {
	mark := fmt.Sprintf("\n# read %016x\n", certReadCount.Add(1))
	size := (len(data) + len(mark) + paddedCertSize - 1) / paddedCertSize * paddedCertSize
	out := bytes.Repeat([]byte{'\n'}, size)
	copy(out, data)
	copy(out[size-len(mark):], mark)
	return out
}

// alwaysReloadCert must be called before the inbound config is built.
func alwaysReloadCert(files ...string) {
	for _, file := range files {
		if !filepath.IsAbs(file) {
			file = platform.GetCertLocation(file)
		}
		alwaysReloadPaths.Store(file, struct{}{})
	}
}
