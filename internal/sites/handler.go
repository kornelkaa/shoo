package sites

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"shoo/internal/local"
	"shoo/internal/stats"
)

// Handler sits in front of the proxy. It serves the PAC file and stats and
// passes every other request to the proxy, which asks Blocked and Decrypt
// what to do with each site.
type Handler struct {
	Proxy http.Handler
	Addr  string
	Log   *log.Logger
	// Stats counts what was blocked (nil: not counted).
	Stats *stats.Recorder

	list    atomic.Pointer[List]
	pac     atomic.Pointer[string]
	blocked atomic.Int64
}

// NewHandler wraps the proxy with ad-domain blocking.
func NewHandler(proxy http.Handler, addr string, list *List, logger *log.Logger) *Handler {
	h := &Handler{Proxy: proxy, Addr: addr, Log: logger}
	h.SetList(list)
	return h
}

// SetList swaps in a new block list.
func (h *Handler) SetList(l *List) {
	pac := PAC(h.Addr, l)
	h.list.Store(l)
	h.pac.Store(&pac)
}

// Stats is what GET /stats returns.
type Stats struct {
	Blocked int64 `json:"blocked"`
	Domains int   `json:"domains"`
	// History is the proxy's saved and current counts (see shoo stats).
	History *stats.Data `json:"history,omitempty"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() && r.Method == http.MethodGet && local.Request(r) {
		local.NoEmbed(w)
		switch r.URL.Path {
		case "/proxy.pac":
			w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
			w.Header().Set("Cache-Control", "no-store")
			io.WriteString(w, *h.pac.Load())
			return
		case "/stats":
			w.Header().Set("Content-Type", "application/json")
			st := Stats{Blocked: h.blocked.Load(), Domains: h.list.Load().Len()}
			if h.Stats != nil {
				d := h.Stats.Snapshot()
				st.History = &d
			}
			json.NewEncoder(w).Encode(st)
			return
		}
	}

	h.Proxy.ServeHTTP(w, r)
}

// Blocked reports whether host is an ad domain, and counts it.
// The proxy answers such requests itself (inside the decrypted connection,
// so macOS has nothing to retry directly).
func (h *Handler) Blocked(host string) bool {
	if !h.list.Load().Blocked(host) {
		return false
	}
	h.blocked.Add(1)
	h.Stats.Add(stats.Domain, host)
	return true
}

// Exempt reports whether no URL of host may be blocked (YouTube, and
// domains added with `shoo allow`).
func (h *Handler) Exempt(host string) bool { return h.list.Load().Exempt(host) }

// CountBlocked counts a request to host blocked some other way: kind is
// stats.Script, stats.Image or stats.Other.
func (h *Handler) CountBlocked(kind, host string) {
	h.blocked.Add(1)
	h.Stats.Add(kind, host)
}

// Decrypt reports whether the proxy decrypts host. Blocked sites are, even
// on the never-decrypt list: their requests are refused inside the connection.
func (h *Handler) Decrypt(host string) bool {
	l := h.list.Load()
	return l.Decrypt(host) || l.Blocked(host)
}

// Watch reloads the list when any list file in dir changes.
func (h *Handler) Watch(dir string, every time.Duration) {
	WatchFiles(ListFiles(dir), every, func() {
		l, err := Load(dir)
		if err != nil {
			h.Log.Printf("reloading block list: %v", err)
			return
		}
		h.SetList(l)
		h.Log.Printf("block list reloaded: %d domains", l.Len())
	})
}

// ListFiles are the files Load reads from dir.
func ListFiles(dir string) []string {
	var out []string
	for _, f := range []string{BlocklistFile, BlockFile, AllowFile, SkipFile} {
		out = append(out, filepath.Join(dir, f))
	}
	return out
}

// WatchFiles calls changed whenever one of the files at paths changes.
func WatchFiles(paths []string, every time.Duration, changed func()) {
	last := filesState(paths)
	for range time.Tick(every) {
		if cur := filesState(paths); cur != last {
			last = cur
			changed()
		}
	}
}

func filesState(paths []string) string {
	var b strings.Builder
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%d/%d;", fi.ModTime().UnixNano(), fi.Size())
		} else {
			b.WriteString("-;")
		}
	}
	return b.String()
}
