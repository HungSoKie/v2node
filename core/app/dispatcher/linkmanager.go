package dispatcher

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/anytls"
	"github.com/xtls/xray-core/proxy/tuic"
)

type ManagedWriter struct {
	writer  buf.Writer
	manager *LinkManager
}

func (w *ManagedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.writer.WriteMultiBuffer(mb)
}

func (w *ManagedWriter) Close() error {
	w.manager.RemoveWriter(w)
	return common.Close(w.writer)
}

type LinkManager struct {
	user   *protocol.MemoryUser
	links  map[*ManagedWriter]buf.Reader
	mu     sync.RWMutex
	closed bool

	// ctx ends when the user is removed. The readers and writers of a TUIC
	// stream cannot be closed or interrupted, so CloseAll alone does not stop it.
	ctx    context.Context
	cancel context.CancelFunc
}

// TUIC and AnyTLS do not attach an account cancellation context to streams.
func needsLinkTracking(user *protocol.MemoryUser) bool {
	switch user.Account.(type) {
	case *tuic.MemoryAccount, *anytls.MemoryAccount:
		return true
	default:
		return false
	}
}

func (d *DefaultDispatcher) RegisterUser(user *protocol.MemoryUser) {
	if !needsLinkTracking(user) {
		return
	}
	manager := &LinkManager{user: user}
	manager.ctx, manager.cancel = context.WithCancel(context.Background())
	if old, ok := d.linkManagers.Swap(user.Email, manager); ok {
		old.(*LinkManager).CloseAll()
	}
}

func (d *DefaultDispatcher) UnregisterUser(email string) {
	if old, ok := d.linkManagers.LoadAndDelete(email); ok {
		old.(*LinkManager).CloseAll()
	}
}

func (d *DefaultDispatcher) trackLink(user *protocol.MemoryUser, writer buf.Writer, reader buf.Reader) (buf.Writer, bool) {
	if !needsLinkTracking(user) {
		return writer, true
	}
	value, ok := d.linkManagers.Load(user.Email)
	if !ok {
		return writer, false
	}
	manager := value.(*LinkManager)
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed || manager.user != user {
		return writer, false
	}
	if manager.links == nil {
		manager.links = make(map[*ManagedWriter]buf.Reader)
	}
	managed := &ManagedWriter{writer: writer, manager: manager}
	manager.links[managed] = reader
	return managed, true
}

func (m *LinkManager) RemoveWriter(writer *ManagedWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		delete(m.links, writer)
	}
}

func (m *LinkManager) CloseAll() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true

	links := m.links
	m.links = nil
	m.mu.Unlock()
	m.cancel()

	for w, r := range links {
		common.Close(w.writer)
		common.Interrupt(r)
	}
}
