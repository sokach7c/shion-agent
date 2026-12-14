package logging

import (
	"strings"
	"testing"
)

func TestFullQueueSkipsRedactionAndAggregatesErrors(t *testing.T) {
	w := &Writer{queue: make(chan logRecord, 128)}
	for range 64 {
		w.queue <- logRecord{}
	}
	data := []byte("token=private-value")
	if n := testing.AllocsPerRun(10, func() { _, _ = w.Write(data) }); n != 0 {
		t.Fatal("dropped record was processed", n)
	}
	if len(w.queue) != 64 || w.dropped.Load() == 0 {
		t.Fatal("error reserve consumed")
	}
	for range 64 {
		_, _ = w.WriteImportant(data)
	}
	before := w.dropped.Load()
	_, _ = w.WriteImportant(data)
	if w.dropped.Load() != before+1 {
		t.Fatal("error overflow lost")
	}
	for range 64 {
		<-w.queue
	}
	if line := string((<-w.queue).data); strings.Contains(line, "private-value") || !strings.Contains(line, "[redacted]") {
		t.Fatal("unredacted queued error")
	}
}
