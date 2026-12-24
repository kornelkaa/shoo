package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"shoo/internal/certs"
)

// setup starts a fake website, the proxy pointed at it, and a client
// that trusts only our CA and sends everything through the proxy.
func setup(t *testing.T) *http.Client {
	t.Helper()
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.RawQuery)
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
	p := New(ca, log.New(io.Discard, "", 0))
	p.Decrypt = func(string) bool { return true }
	// Route every site to the fake server.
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
	}}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: lookup www.example.com: connection refused")
}

func TestUnreachableSiteExplains(t *testing.T) {
	dir := t.TempDir()
	if err := certs.Generate(dir, false, nil); err != nil {
		t.Fatal(err)
	}
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	p := New(ca, log.New(&logged, "", 0))
	p.Decrypt = func(string) bool { return true }
	p.Upstream = failingTransport{}
	ps := httptest.NewServer(p)
	defer ps.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	proxyURL, _ := url.Parse(ps.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := c.Get("https://www.example.com/watch")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "shoo skip www.example.com") {
		t.Errorf("got %d %q", resp.StatusCode, b)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("error page can be sniffed as HTML")
	}
	if l := logged.String(); !strings.Contains(l, "proxy error") || strings.Contains(l, "example.com") {
		t.Errorf("log should have the error without the site's name: %q", l)
	}
}

// Semicolons in the query must reach the site: Google Fonts uses them
// (family=Roboto:wght@300;400).
func TestQueryWithSemicolonsKept(t *testing.T) {
	c := setup(t)
	q := "family=Roboto:wght@300;400;500;700&family=Open+Sans:wght@300..900&display=swap"
	resp, err := c.Get("https://www.example.com/echo-query?" + q)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != q {
		t.Fatalf("query changed on the way:\n got %s\nwant %s", b, q)
	}
}

// The log is kept: it must not say which sites were visited.
func TestRefusedCertificateNotNamedInLog(t *testing.T) {
	dir := t.TempDir()
	if err := certs.Generate(dir, false, nil); err != nil {
		t.Fatal(err)
	}
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	p := New(ca, log.New(pw, "", 0))
	p.Decrypt = func(string) bool { return true }
	ps := httptest.NewServer(p)
	defer ps.Close()
	proxyURL, _ := url.Parse(ps.URL)
	// Doesn't trust shoo's certificate, like an app that pins its own.
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	if _, err := c.Get("https://pinned.example.com/"); err == nil {
		t.Fatal("the certificate was accepted")
	}
	b := make([]byte, 500)
	n, _ := pr.Read(b)
	if l := string(b[:n]); !strings.Contains(l, "refused") || strings.Contains(l, "example.com") {
		t.Errorf("log = %q", l)
	}
	if p.shouldDecrypt("pinned.example.com") {
		t.Error("still decrypted")
	}
}
