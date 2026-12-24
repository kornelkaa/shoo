// Package proxy is the local HTTP proxy. It decrypts HTTPS so it can:
//   - answer requests to ad domains itself, so they never load,
//   - link stylesheets into pages that hide ad boxes (internal/cosmetic).
//
// Which sites are decrypted is up to Decrypt; the rest are tunneled through
// untouched.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"syscall"
	"time"

	"shoo/internal/certs"
	"shoo/internal/cosmetic"
)

// retryRefused is how long a site isn't decrypted after an app refused shoo's
// certificate for it.
const retryRefused = time.Hour

type Proxy struct {
	CA *certs.Authority
	// Upstream sends requests to the real servers.
	Upstream http.RoundTripper
	Log      *log.Logger

	// Decrypt reports whether HTTPS to host is decrypted (nil: nothing is).
	Decrypt func(host string) bool
	// Blocked reports whether host is an ad domain; its requests fail (see
	// refuse) instead of reaching the site (nil: nothing blocked).
	Blocked func(host string) bool
	// Cosmetic hides ad elements in decrypted pages (nil: off).
	Cosmetic *cosmetic.Engine
	// Filter reports whether one request (to scheme://host) should be
	// blocked by URL, e.g. a single ad script on a site (nil: off).
	Filter func(r *http.Request, scheme, host string) bool

	once  sync.Once
	conns *connListener
	// rejected holds hosts whose client refused our certificate (an app
	// that pins its certificates) and when: they're tunneled for a while.
	rejected sync.Map
}

func (p *Proxy) blocked(host string) bool { return p.Blocked != nil && p.Blocked(host) }

// shouldDecrypt decides whether a CONNECT to host:443 is decrypted.
func (p *Proxy) shouldDecrypt(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	// Never-decrypt sites the CA excludes, or a CA about to expire:
	// tunnel instead of showing a certificate error.
	if !p.CA.CanSign(host) {
		return false
	}
	if p.Cosmetic != nil && host == cosmetic.AssetHost {
		return true
	}
	if at, ok := p.rejected.Load(host); ok && time.Since(at.(time.Time)) < retryRefused {
		return false
	}
	return p.Decrypt != nil && p.Decrypt(host)
}

// New returns a proxy with a sensible upstream transport.
func New(ca *certs.Authority, logger *log.Logger) *Proxy {
	return &Proxy{
		CA: ca,
		Upstream: &http.Transport{
			Proxy:               nil, // never loop back through a system proxy
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConnsPerHost: 20,
			IdleConnTimeout:     90 * time.Second,
		},
		Log: logger,
	}
}

func (p *Proxy) start() {
	p.conns = newConnListener()
	// HTTP/2 too: browsers limit how many connections they open to a proxy.
	// "Unencrypted" because TLS already ended in intercept.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Protocols:         protocols,
		Handler:           p.reverseProxy(),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          p.Log,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if mc, ok := c.(*mitmConn); ok {
				return context.WithValue(ctx, hostKey{}, mc.host)
			}
			return ctx
		},
	}
	go srv.Serve(p.conns)
}

// ServeHTTP handles requests made to the proxy itself.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.once.Do(p.start)
	switch {
	case r.Method == http.MethodConnect:
		p.handleConnect(w, r)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		p.plainHTTP().ServeHTTP(w, r)
	default:
		http.Error(w, "shoo proxy", http.StatusBadRequest)
	}
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		return
	}
	conn := &bufConn{Conn: clientConn, r: rw.Reader}

	if port == "443" && p.shouldDecrypt(host) {
		p.intercept(conn, strings.ToLower(strings.TrimSuffix(host, ".")))
		return
	}
	if p.blocked(host) {
		conn.Close() // not decryptable (other port or IP): just end it
		return
	}
	go tunnel(conn, r.Host)
}

type hostKey struct{}

// mitmConn is a decrypted connection and the site it was opened for.
type mitmConn struct {
	*tls.Conn
	host string
}

// intercept terminates TLS with a certificate for the site and hands the
// decrypted connection to the internal HTTP server.
func (p *Proxy) intercept(conn net.Conn, connectHost string) {
	tlsConn := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = connectHost
			}
			return p.CA.LeafFor(name)
		},
	})
	go func() {
		tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			if strings.Contains(err.Error(), "remote error") {
				// The client refused our certificate (an app that only
				// trusts its own). Stop decrypting this site for a while. The
				// log must not say which site.
				p.rejected.Store(connectHost, time.Now())
				p.Log.Printf("an app refused shoo's certificate for a site; not decrypting that site for %v", retryRefused)
			}
			tlsConn.Close()
			return
		}
		tlsConn.SetDeadline(time.Time{})
		mc := &mitmConn{Conn: tlsConn, host: connectHost}
		if !p.conns.push(mc) {
			tlsConn.Close()
		}
	}()
}

func (p *Proxy) reverseProxy() http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Send the query exactly as the browser wrote it. ReverseProxy
			// drops parameters containing ";", which breaks URLs like Google
			// Fonts' family=Roboto:wght@300;400.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = pr.In.Host
			pr.Out.Host = pr.In.Host
			if p.Cosmetic != nil && isPage(pr.In) {
				// Let the Go transport request gzip and decompress it for us,
				// so the body we edit is plain HTML.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		Transport:      p.Upstream,
		ModifyResponse: p.modifyResponse,
		FlushInterval:  -1,
		ErrorLog:       noLog,
		ErrorHandler:   p.proxyError,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Requests always go to the site the connection was opened for,
		// whatever Host header the client sends.
		host, _ := r.Context().Value(hostKey{}).(string)
		if host == "" {
			http.Error(w, "unknown site", http.StatusBadRequest)
			return
		}
		r.Host = host
		if p.Cosmetic != nil && host == cosmetic.AssetHost {
			p.Cosmetic.ServeAsset(w, r)
			return
		}
		if p.blocked(host) || p.Filter != nil && p.Filter(r, "https", host) {
			refuse()
		}
		rp.ServeHTTP(w, r)
	})
}

// isPage reports whether the browser is loading a page (or a frame in one),
// not a script, image or API call.
func isPage(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "document", "iframe", "frame":
		return true
	case "":
		return strings.Contains(r.Header.Get("Accept"), "text/html")
	}
	return false
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	if p.Cosmetic != nil && resp.StatusCode == http.StatusOK && isPage(resp.Request) {
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		ce := resp.Header.Get("Content-Encoding")
		if mt == "text/html" && (ce == "" || ce == "identity") {
			p.Cosmetic.Inject(hostOnly(resp.Request.Host), resp)
		}
	}
	return nil
}

// proxyError answers a request the site couldn't be reached for. A client
// that went away (a closed tab, a cancelled fetch) is normal and not logged.
// The page gets the full error, the log only its kind: see errorKind.
func (p *Proxy) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	if !errors.Is(err, context.Canceled) {
		p.Log.Printf("proxy error: %s", errorKind(err))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadGateway)
	fmt.Fprintf(w, "shoo couldn't reach this site: %v\n\nIf it works without shoo, stop decrypting it with:\n  shoo skip %s\n", err, hostOnly(r.Host))
}

// noLog drops ReverseProxy's own messages: they name the addresses of the
// sites being visited.
var noLog = log.New(io.Discard, "", 0)

// errorKind describes err without the site's name or address, which error
// texts contain: the log must not become a record of the sites you visit.
func errorKind(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.As(err, &dns):
		return "a site's name couldn't be looked up"
	case errors.As(err, &cert):
		return "a site's certificate isn't valid"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "a site took too long to answer"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "a site refused the connection"
	}
	return "the connection to a site failed"
}

// plainHTTP forwards http:// requests. Blocked requests fail (see refuse).
func (p *Proxy) plainHTTP() http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			u := *pr.In.URL
			pr.Out.URL = &u
			pr.Out.Host = pr.In.URL.Host
		},
		Transport:    p.Upstream,
		ErrorLog:     noLog,
		ErrorHandler: p.proxyError,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.blocked(r.URL.Hostname()) || p.Filter != nil && p.Filter(r, "http", r.URL.Host) {
			refuse()
		}
		rp.ServeHTTP(w, r)
	})
}

// refuse ends a blocked request by closing the connection without an
// answer, so the page sees a network error, as with a browser ad blocker.
// (An empty 403 also stops the ad, but scripts that check whether a request
// failed, like ad-block testers, see it as loaded.) It happens inside the
// decrypted connection, which the browser already opened through shoo, so
// macOS doesn't retry the request directly. The HTTP server recovers this
// panic and closes the connection quietly.
func refuse() { panic(http.ErrAbortHandler) }

func tunnel(client net.Conn, target string) {
	defer client.Close()
	server, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return
	}
	defer server.Close()
	done := make(chan struct{}, 2)
	// Each direction ends by itself: a client may finish sending before the
	// answer comes.
	go func() { io.Copy(server, client); closeWrite(server); done <- struct{}{} }()
	go func() { io.Copy(client, server); closeWrite(client); done <- struct{}{} }()
	<-done
	<-done
}

// closeWrite tells the other end of c that nothing more is coming.
func closeWrite(c net.Conn) {
	if b, ok := c.(*bufConn); ok {
		c = b.Conn
	}
	if t, ok := c.(*net.TCPConn); ok {
		t.CloseWrite()
		return
	}
	c.Close()
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// bufConn reads from the hijacked bufio.Reader first, so no bytes the client
// sent right after CONNECT are lost.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// connListener feeds decrypted connections to an http.Server.
type connListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newConnListener() *connListener {
	return &connListener{ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *connListener) push(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.closed:
		return false
	}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *connListener) Addr() net.Addr { return dummyAddr{} }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "mitm" }
func (dummyAddr) String() string  { return "mitm" }
