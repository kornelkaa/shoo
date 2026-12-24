package proxy

import (
	"io"
	"net"
	"testing"
)

// A client that finishes sending first must still get the whole answer.
func TestTunnelKeepsAnswerAfterHalfClose(t *testing.T) {
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	site, px := listen(), listen()
	go func() {
		c, err := site.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadAll(c) // answers only once the client is done sending
		io.WriteString(c, "reply")
	}()
	go func() {
		if c, err := px.Accept(); err == nil {
			tunnel(c, site.Addr().String())
		}
	}()
	c, err := net.Dial("tcp", px.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "request")
	c.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c); string(b) != "reply" {
		t.Errorf("got %q, %v; want the reply", b, err)
	}
}
