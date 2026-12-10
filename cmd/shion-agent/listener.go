package main

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

const listenCloseGrace = 5 * time.Second

// listenGate opens and closes the Agent's inbound listener at runtime.
//
// While WebSocket is available the controller sends every request over WS RPC;
// the inbound port (default 23889) is only the HTTP/Pull fallback. The listener
// is therefore closed, after a grace period, once WS connects to hide the Agent,
// and reopened as soon as WS drops.
//
// Only the net.Listener is toggled; the same *http.Server serves each new
// listener and is never shut down here. mu guards all state.
type listenGate struct {
	mu          sync.Mutex
	server      *http.Server
	addr        string       // configured address, e.g. ":23889"
	ln          net.Listener // current listener; nil while closed
	timer       *time.Timer  // pending delayed close
	wsConnected bool         // latest WebSocket connection state
	timerGen    uint64       // invalidated on every state toggle or stop
	stopped     bool         // process exiting; ignore further toggles
}

// newListenGate takes over a bound listener and starts serving on it.
func newListenGate(server *http.Server, ln net.Listener) *listenGate {
	g := &listenGate{server: server, addr: server.Addr, ln: ln}
	g.serve(ln)
	return g
}

func (g *listenGate) serve(ln net.Listener) {
	go func() {
		// net.ErrClosed from ln.Close and ErrServerClosed from Shutdown are expected.
		if err := g.server.Serve(ln); err != nil &&
			!errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			slog.Error("Inbound HTTP server stopped unexpectedly", "event", "listener.serve", "cause", logging.Cause(err))
		}
	}()
}

// onWSConnected closes the inbound listener after a grace period once WS is authenticated.
func (g *listenGate) onWSConnected() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return
	}
	g.wsConnected = true
	g.timerGen++
	gen := g.timerGen
	if g.timer != nil {
		g.timer.Stop()
	}
	g.timer = time.AfterFunc(listenCloseGrace, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.stopped || !g.wsConnected || g.timerGen != gen {
			return
		}
		g.timer = nil
		if g.ln == nil {
			return
		}
		slog.Info("Authenticated WebSocket connected; hiding inbound port", "event", "listener.hidden")
		_ = g.ln.Close()
		g.ln = nil
	})
}

// onWSDisconnected reopens the listener at once so the HTTP/Pull fallback stays reachable.
func (g *listenGate) onWSDisconnected() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return
	}
	g.wsConnected = false
	g.timerGen++
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	if g.ln != nil {
		return // already listening
	}
	var ln net.Listener
	var err error
	for i := 0; i < 5; i++ {
		if ln, err = net.Listen("tcp", g.addr); err == nil {
			break
		}
		if i == 4 {
			break
		}
		g.mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		g.mu.Lock()
		if g.stopped || g.wsConnected || g.ln != nil {
			return
		}
	}
	if err != nil {
		slog.Error("Inbound listener reopen failed; HTTP and Pull fallback unavailable until next WebSocket disconnect", "event", "listener.reopen", "attempts", 5, "cause", logging.Cause(err))
		return
	}
	g.ln = ln
	slog.Info("WebSocket disconnected; inbound listener reopened for fallback", "event", "listener.reopen")
	g.serve(ln)
}

// stop cancels a pending close and disables further toggles while the process exits.
func (g *listenGate) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopped = true
	g.timerGen++
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
}
