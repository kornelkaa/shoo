package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shoo/internal/certs"
	"shoo/internal/cosmetic"
	"shoo/internal/netfilter"
)

// setupAllSites runs the proxy the way shoo does now: every site decrypted,
// ad domains blocked, ad boxes hidden. All upstream traffic goes to one fake
// server, which counts the requests it gets.
func setupAllSites(t *testing.T) (*http.Client, *atomic.Int64) {
	t.Helper()
	hits := new(atomic.Int64)
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			io.WriteString(w, "<!doctype html><html><head><title>t</title></head><body>hi</body></html>")
		default:
			w.Header().Set("Content-Type", "application/javascript")
			io.WriteString(w, "var x=1;")
		}
	}))
	t.Cleanup(fake.Close)

	dir := t.TempDir()
	if err := certs.Generate(dir, false, nil); err != nil {
		t.Fatal(err)
	}
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := cosmetic.Parse(strings.NewReader("##.ad-box\nexample.com##.example-ad\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := New(ca, log.New(io.Discard, "", 0))
	p.Decrypt = func(host string) bool { return host != "bank.example" }
	p.Blocked = func(host string) bool { return strings.HasSuffix(host, "ads.example") }
	p.Cosmetic = cosmetic.NewEngine(rules)
	urlRules, err := netfilter.Parse(strings.NewReader("/ads/banner.js\n||tracker.example^$third-party\n@@||www.example.com/ads/banner.js$domain=allowed.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	p.Filter = func(r *http.Request, scheme, host string) bool {
		return urlRules.Match(netfilter.FromHTTP(r, scheme, host)) != ""
	}
	p.Upstream = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", fake.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test only: fake server cert
	}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	proxyURL, _ := url.Parse(ps.URL)
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}, hits
}

func fetch(t *testing.T, c *http.Client, u string, page bool) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	if page {
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Accept", "text/html,*/*")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestPagesGetHidingStylesheets(t *testing.T) {
	c, _ := setupAllSites(t)
	resp, body := fetch(t, c, "https://www.example.com/page", true)
	if !strings.Contains(body, `<head><link rel="stylesheet" href="https://assets.shoo.internal/g.css`) ||
		!strings.Contains(body, "s.css?h=www.example.com") || !strings.HasSuffix(body, "</html>") {
		t.Errorf("page = %q", body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'self' https://assets.shoo.internal") {
		t.Errorf("CSP = %q", csp)
	}
	// Scripts and other files are passed through unchanged.
	if _, body := fetch(t, c, "https://www.example.com/app.js", false); body != "var x=1;" {
		t.Errorf("script = %q", body)
	}
}

func TestStylesheetsServed(t *testing.T) {
	c, hits := setupAllSites(t)
	resp, body := fetch(t, c, "https://"+cosmetic.AssetHost+"/s.css?h=www.example.com&v=1", false)
	if resp.StatusCode != 200 || !strings.Contains(body, ".example-ad") || !strings.Contains(resp.Header.Get("Content-Type"), "text/css") {
		t.Errorf("s.css: %d %q", resp.StatusCode, body)
	}
	if _, body := fetch(t, c, "https://"+cosmetic.AssetHost+"/g.css?v=1", false); !strings.Contains(body, ".ad-box") {
		t.Errorf("g.css = %q", body)
	}
	if hits.Load() != 0 {
		t.Error("stylesheet requests must not leave the Mac")
	}
}

func TestAdDomainsAnsweredByProxy(t *testing.T) {
	c, hits := setupAllSites(t)
	for _, u := range []string{"https://cdn.ads.example/tag.js", "http://ads.example/pixel.gif"} {
		if resp, err := c.Get(u); err == nil {
			resp.Body.Close()
			t.Errorf("%s: got %d, want a network error", u, resp.StatusCode)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("ad requests reached the site %d times", hits.Load())
	}
}

func TestShouldDecrypt(t *testing.T) {
	dir := t.TempDir()
	if err := certs.Generate(dir, false, []string{"paypal.com"}); err != nil {
		t.Fatal(err)
	}
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		CA:      ca,
		Decrypt: func(h string) bool { return h != "bank.example" },
		Blocked: func(h string) bool { return h == "ads.paypal.com" },
	}
	for host, want := range map[string]bool{
		"www.example.com": true,
		"bank.example":    false,
		"1.2.3.4":         false,
		"bad host":        false,
		// The CA can't sign for these, so they're tunneled (or, when
		// blocked, closed) instead of decrypted.
		"www.paypal.com": false,
		"ads.paypal.com": false,
	} {
		if got := p.shouldDecrypt(host); got != want {
			t.Errorf("shouldDecrypt(%q) = %v, want %v", host, got, want)
		}
	}
	p.rejected.Store("www.example.com", time.Now())
	if p.shouldDecrypt("www.example.com") {
		t.Error("a host whose app refused our certificate must be tunneled")
	}
	p.rejected.Store("www.example.com", time.Now().Add(-2*retryRefused))
	if !p.shouldDecrypt("www.example.com") {
		t.Error("a refusal should be forgotten after a while")
	}
}

// Browsers open few connections to a proxy, so they need HTTP/2 to load many
// files at once. A refused request must not end the others.
func TestHTTP2ToBrowser(t *testing.T) {
	c, _ := setupAllSites(t)
	c.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	resp, body := fetch(t, c, "https://www.example.com/page", true)
	if resp.ProtoMajor != 2 || !strings.Contains(body, "g.css") {
		t.Errorf("%s %q", resp.Proto, body)
	}
	if resp, err := c.Get("https://www.example.com/ads/banner.js"); err == nil {
		resp.Body.Close()
		t.Error("ad script loaded")
	}
	if resp, _ := fetch(t, c, "https://www.example.com/app.js", false); resp.StatusCode != 200 {
		t.Errorf("after a refused request: %d", resp.StatusCode)
	}
}

// WebSockets use HTTP/1.1 also when the browser speaks HTTP/2.
func TestWebSocketUpgrade(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		line, _ := rw.ReadString('\n')
		io.WriteString(conn, "echo "+line)
	}))
	defer site.Close()
	dir := t.TempDir()
	if err := certs.Generate(dir, false, nil); err != nil {
		t.Fatal(err)
	}
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := New(ca, log.New(io.Discard, "", 0))
	p.Decrypt = func(string) bool { return true }
	up := p.Upstream.(*http.Transport)
	up.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test only: fake server cert
	up.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	}
	ps := httptest.NewServer(p)
	defer ps.Close()

	raw, err := net.Dial("tcp", ps.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(raw, "CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(raw), nil); err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	conn := tls.Client(raw, &tls.Config{ServerName: "www.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}})
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: www.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal(resp, err)
	}
	io.WriteString(conn, "hi\n")
	if l, err := br.ReadString('\n'); l != "echo hi\n" {
		t.Errorf("got %q, %v", l, err)
	}
}

// Single ad scripts and trackers are blocked by URL (a network error, 0
// here); the rest of the site still loads.
func TestURLRules(t *testing.T) {
	c, hits := setupAllSites(t)
	get := func(u, referer string) int {
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Sec-Fetch-Dest", "script")
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		resp, err := c.Do(req)
		if err != nil {
			return 0 // refused: network error
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	cases := []struct {
		url, referer string
		want         int
	}{
		{"https://www.example.com/ads/banner.js", "https://www.example.com/", 0},
		{"https://www.example.com/app.js", "https://www.example.com/", 200},
		{"https://www.example.com/ads/banner.js", "https://allowed.example/", 200}, // @@ exception
		{"https://tracker.example/t.js", "https://www.example.com/", 0},
		{"https://tracker.example/t.js", "https://tracker.example/", 200}, // first-party
		{"http://www.example.com/ads/banner.js", "", 0},
	}
	for _, c := range cases {
		before := hits.Load()
		if got := get(c.url, c.referer); got != c.want {
			t.Errorf("%s from %q: %d, want %d", c.url, c.referer, got, c.want)
		}
		if c.want == 0 && hits.Load() != before {
			t.Errorf("%s reached the site", c.url)
		}
	}
}
