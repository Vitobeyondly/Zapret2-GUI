package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestTgH2Bridge(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(append([]byte("ok:"), b[:5]...)) // 8 байт
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	tgH2TLS = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}
	tgH2Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}
	tgH2Cl = nil
	tgH2Once = sync.Once{}
	secret := bytes.Repeat([]byte{7}, 16)
	rt := &tgRT{cfg: tgCfg{Buf: 64, CF: true}, secret: secret, cf: []string{"example.test"}, pool: map[string]*tgPool{}}
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer pl.Close()
	go func() { c, _ := pl.Accept(); rt.handle(c); c.Close() }()
	init := make([]byte, 64)
	rand.Read(init)
	k := sha256.Sum256(append(append([]byte{}, init[8:40]...), secret...))
	cEnc := ctr(k[:], init[40:56])
	p := append([]byte{}, init...)
	copy(p[56:60], []byte{0xee, 0xee, 0xee, 0xee})
	binary.LittleEndian.PutUint16(p[60:], uint16(0xfffe)) // -2: медиа DC2
	e := make([]byte, 64)
	cEnc.XORKeyStream(e, p)
	hs := append(append([]byte{}, init[:56]...), e[56:]...)
	r := rev(init[8:56])
	kd := sha256.Sum256(append(append([]byte{}, r[:32]...), secret...))
	cDec := ctr(kd[:], r[32:48])
	c, _ := net.Dial("tcp", pl.Addr().String())
	defer c.Close()
	pkt := append(binary.LittleEndian.AppendUint32(nil, 12), []byte("HELLO.......")...)
	cEnc.XORKeyStream(pkt, pkt)
	c.Write(append(hs, pkt...))
	rb := make([]byte, 12)
	io.ReadFull(c, rb)
	cDec.XORKeyStream(rb, rb)
	if binary.LittleEndian.Uint32(rb) != 8 || string(rb[4:]) != "ok:HELLO" {
		t.Fatalf("%q", rb)
	}
}

func TestTgPayloadFrame(t *testing.T) {
	if g := tgFrame([]byte{1, 2, 3, 4}, []byte{0xef}); !bytes.Equal(g, []byte{1, 1, 2, 3, 4}) {
		t.Fatal(g)
	}
	if g := tgPayload([]byte{1, 1, 2, 3, 4}, []byte{0xef}); !bytes.Equal(g, []byte{1, 2, 3, 4}) {
		t.Fatal(g)
	}
	f := append([]byte{0x2b, 0, 0, 0}, bytes.Repeat([]byte{5}, 43)...) // 24+16 + 3 padding
	if g := tgPayload(f, []byte{0xdd}); len(g) != 40 {
		t.Fatal(len(g))
	}
}

func TestTgH2ProbeNoH2(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	tgH2TLS = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}
	tgH2Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}
	if err := tgH2Probe("kws2.example.test"); err == nil {
		t.Fatal("ожидалась ошибка: сервер без h2")
	}
}

func TestTgH2HostCache(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	addr, dials := srv.Listener.Addr().String(), 0
	tgH2TLS = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}
	tgH2Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}
	tgH2Good.Delete("dc4")
	tgH2Bad.Delete("dc4")
	rt := &tgRT{cf: []string{"example.test"}}
	for i := 0; i < 3; i++ {
		if rt.h2Host(4) != "kws4.example.test" {
			t.Fatal("домен не выбран")
		}
	}
	if dials != 1 {
		t.Fatal("проверок TLS:", dials)
	}
}
