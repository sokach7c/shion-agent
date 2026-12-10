package policy

import (
	"context"
	"io"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

// Wrap accounts only the routed payload, not the transport or multiplexing envelope.
func (m *PolicyManager) Wrap(ctx context.Context, tag, email, source string, link *transport.Link) (context.Context, *transport.Link, error) {
	reader, writer := link.Reader, link.Writer
	s, err := m.Open(ctx, tag, email, source, func() { common.Interrupt(reader); common.Interrupt(writer) })
	if err != nil || s == nil {
		return ctx, link, err
	}
	ends := new(atomic.Int32)
	return s.ctx, &transport.Link{Reader: &policyReader{base: reader, session: s, ends: ends}, Writer: &policyWriter{base: writer, session: s, ends: ends}}, nil
}

type policyReader struct {
	base    buf.Reader
	session *Session
	ends    *atomic.Int32
	ended   atomic.Bool
}

func (r *policyReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.base.ReadMultiBuffer()
	if !mb.IsEmpty() {
		if chargeErr := r.session.Charge(int(mb.Len()), true); chargeErr != nil {
			buf.ReleaseMulti(mb)
			r.session.Close()
			return nil, chargeErr
		}
		r.session.manager.traffic.record(int64(mb.Len()))
	}
	if err != nil {
		if err != io.EOF {
			r.session.Close()
		} else if r.ended.CompareAndSwap(false, true) && r.ends.Add(1) == 2 {
			r.session.Close()
		}
	}
	return mb, err
}
func (r *policyReader) Interrupt() { r.session.Close() }

type policyWriter struct {
	base    buf.Writer
	session *Session
	ends    *atomic.Int32
	ended   atomic.Bool
}

func (w *policyWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	size := mb.Len()
	if err := w.session.Charge(int(size), false); err != nil {
		buf.ReleaseMulti(mb)
		w.session.Close()
		return err
	}
	if err := w.base.WriteMultiBuffer(mb); err != nil {
		w.session.Close()
		return err
	}
	w.session.manager.traffic.record(int64(size))
	return nil
}
func (w *policyWriter) Close() error {
	err := common.Close(w.base)
	if w.ended.CompareAndSwap(false, true) && w.ends.Add(1) == 2 {
		w.session.Close()
	}
	return err
}
func (w *policyWriter) Interrupt() { w.session.Close() }
