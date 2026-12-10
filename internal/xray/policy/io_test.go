package policy

import (
	"context"
	"io"
	"testing"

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
	var traffic int64
	for _, day := range m.Report()["client_traffic_days"].(TrafficDays) {
		traffic += day.Bytes
	}
	if traffic != 7 {
		t.Fatal("payload was not recorded", traffic)
	}
}
