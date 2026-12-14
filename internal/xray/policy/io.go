package policy

import (
	"context"
	"io"
	"sync/atomic"
	"time"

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
	r := &policyReader{base: reader, session: s, ends: ends}
	wrapped := &transport.Link{Reader: r, Writer: &policyWriter{base: writer, session: s, ends: ends}}
	if timed, ok := reader.(buf.TimeoutReader); ok {
		wrapped.Reader = &policyTimeoutReader{r, timed}
	}
	return s.ctx, wrapped, nil
}

type policyReader struct {
	base    buf.Reader
	session *Session
	ends    *atomic.Int32
	ended   atomic.Bool
}

func (r *policyReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.result(r.base.ReadMultiBuffer())
}

type policyTimeoutReader struct {
	*policyReader
	timed buf.TimeoutReader
}

func (r *policyTimeoutReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	return r.result(r.timed.ReadMultiBufferTimeout(d))
}

func (r *policyReader) result(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if !mb.IsEmpty() {
		if chargeErr := r.session.Charge(int(mb.Len()), true); chargeErr != nil {
			buf.ReleaseMulti(mb)
			r.session.Abort()
			return nil, chargeErr
		}
	}
	if err != nil && err != buf.ErrReadTimeout {
		if err != io.EOF {
			r.session.Abort()
		} else if r.ended.CompareAndSwap(false, true) && r.ends.Add(1) == 2 {
			r.session.Finish()
		}
	}
	return mb, err
}
func (r *policyReader) Interrupt() { r.session.Abort() }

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
		w.session.Abort()
		return err
	}
	if err := w.base.WriteMultiBuffer(mb); err != nil {
		w.session.Abort()
		return err
	}
	return nil
}
func (w *policyWriter) Close() error {
	err := common.Close(w.base)
	if err != nil {
		w.session.Abort()
	} else if w.ended.CompareAndSwap(false, true) && w.ends.Add(1) == 2 {
		w.session.Finish()
	}
	return err
}
func (w *policyWriter) Interrupt() { w.session.Abort() }
