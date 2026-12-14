package policy

import (
	"context"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/pipe"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

type oneRead struct{ data []byte }

func (r *oneRead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(r.data) == 0 {
		return nil, io.EOF
	}
	b := buf.New()
	_, _ = b.Write(r.data)
	r.data = nil
	return buf.MultiBuffer{b}, io.EOF
}

type recordingWriter struct{ bytes int32 }

func (w *recordingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.bytes += mb.Len()
	buf.ReleaseMulti(mb)
	return nil
}

func TestWrapRecordsPayloadInBothDirections(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	authorize(t, m, p)
	sink := &recordingWriter{}
	ctx, link, err := m.Wrap(context.Background(), p.Tag, p.Email, "192.0.2.1", &transport.Link{Reader: &oneRead{data: []byte("up!")}, Writer: sink})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := link.Reader.(buf.TimeoutReader); ok {
		t.Fatal("plain reader acquired timeout support")
	}
	mb, err := link.Reader.ReadMultiBuffer()
	if err != io.EOF || mb.Len() != 3 {
		t.Fatal("read", mb.Len(), err)
	}
	buf.ReleaseMulti(mb)
	b := buf.New()
	_, _ = b.Write([]byte("down"))
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	if err := link.Writer.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("completed stream not closed")
	}
	rows := flushUsage(t, m)
	if len(rows) != 1 || rows[0].Uplink != 3 || rows[0].Downlink != 4 || rows[0].Billed != 7 || rows[0].Connections != 0 || sink.bytes != 4 {
		t.Fatal(rows, sink.bytes)
	}
}

func TestPipeTimeoutAndGracefulTail(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	authorize(t, m, p)
	reader, up := pipe.New()
	down, writer := pipe.New()
	ctx, link, err := m.Wrap(t.Context(), p.Tag, p.Email, "192.0.2.1", &transport.Link{Reader: reader, Writer: writer})
	if err != nil {
		t.Fatal(err)
	}
	timed := link.Reader.(buf.TimeoutReader)
	if _, err := timed.ReadMultiBufferTimeout(time.Millisecond); err != buf.ErrReadTimeout || ctx.Err() != nil {
		t.Fatal(err, ctx.Err())
	}
	request := buf.New()
	_, _ = request.WriteString("up")
	if err := up.WriteMultiBuffer(buf.MultiBuffer{request}); err != nil {
		t.Fatal(err)
	}
	mb, err := timed.ReadMultiBufferTimeout(time.Second)
	if err != nil || mb.Len() != 2 {
		t.Fatal(err, mb.Len())
	}
	buf.ReleaseMulti(mb)
	if err := up.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := link.Reader.ReadMultiBuffer(); err != io.EOF {
		t.Fatal(err)
	}
	response := buf.New()
	_, _ = response.WriteString("tail")
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{response}); err != nil {
		t.Fatal(err)
	}
	if err := common.Close(link.Writer); err != nil || ctx.Err() == nil {
		t.Fatal(err, ctx.Err())
	}
	mb, err = down.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(mb)
	if err != nil || mb.String() != "tail" {
		t.Fatal(err, mb.String())
	}
	row := flushUsage(t, m)[0]
	if row.Uplink != 2 || row.Downlink != 4 || row.Connections != 0 {
		t.Fatal(row)
	}
}

func TestPipeAbortInterruptsBothEnds(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	authorize(t, m, p)
	reader, up := pipe.New()
	down, writer := pipe.New()
	ctx, link, err := m.Wrap(t.Context(), p.Tag, p.Email, "192.0.2.1", &transport.Link{Reader: reader, Writer: writer})
	if err != nil {
		t.Fatal(err)
	}
	common.Interrupt(link.Reader)
	if _, err := down.ReadMultiBufferTimeout(time.Second); err == nil || err == buf.ErrReadTimeout || ctx.Err() == nil {
		t.Fatal(err, ctx.Err())
	}
	b := buf.New()
	_, _ = b.WriteString("cancelled")
	if up.WriteMultiBuffer(buf.MultiBuffer{b}) == nil {
		t.Fatal("uplink remained open")
	}
}
