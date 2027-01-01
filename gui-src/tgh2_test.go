package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// клиент obfuscated2: рукопожатие и потоки шифрования
func tgClient(secret []byte, tag byte, idx int16) (hs []byte, enc, dec cipher.Stream) {
	init := make([]byte, 64)
	rand.Read(init)
	k := sha256.Sum256(append(append([]byte{}, init[8:40]...), secret...))
	cEnc := ctr(k[:], init[40:56])
	p := append([]byte{}, init...)
	copy(p[56:60], []byte{tag, tag, tag, tag})
	binary.LittleEndian.PutUint16(p[60:], uint16(idx))
	e := make([]byte, 64)
	cEnc.XORKeyStream(e, p)
	r := rev(init[8:56])
	kd := sha256.Sum256(append(append([]byte{}, r[:32]...), secret...))
	return append(append([]byte{}, init[:56]...), e[56:]...), cEnc, ctr(kd[:], r[32:48])
}

func h2Server(t *testing.T, h http.HandlerFunc) *tgRT {
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	addr := srv.Listener.Addr().String()
	tgH2TLS = &tls.Config{InsecureSkipVerify: true}
	tgH2Dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	}
	rt := newTgRT(tgCfg{Buf: 64, CF: true, CFDom: "example.test"}, bytes.Repeat([]byte{7}, 16))
	t.Cleanup(func() { rt.close(); srv.CloseClientConnections(); srv.Close(); tgH2TLS, tgH2Dial = nil, nil })
	return rt
}

// один медиа-клиент DC2: отправляет пакет и читает ответ нужной длины
func h2Roundtrip(t *testing.T, rt *tgRT, body []byte, n int) []byte {
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { pl.Close() })
	go func() { c, _ := pl.Accept(); rt.handle(c); c.Close() }()
	hs, enc, dec := tgClient(rt.secret, 0xee, -2)
	c, _ := net.Dial("tcp", pl.Addr().String())
	t.Cleanup(func() { c.Close() })
	pkt := append(binary.LittleEndian.AppendUint32(nil, uint32(len(body))), body...)
	enc.XORKeyStream(pkt, pkt)
	c.Write(append(hs, pkt...))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	rb := make([]byte, n)
	if _, err := io.ReadFull(c, rb); err != nil {
		t.Fatal(err)
	}
	dec.XORKeyStream(rb, rb)
	return rb
}

func TestTgH2Bridge(t *testing.T) {
	rt := h2Server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Write(append([]byte("ok:"), b[:5]...))
	})
	rb := h2Roundtrip(t, rt, []byte("HELLO..................."), 12)
	if binary.LittleEndian.Uint32(rb) != 8 || string(rb[4:]) != "ok:HELLO" {
		t.Fatalf("%q", rb)
	}
}

// первый ответ пустой — данные должны прийти на повтор того же запроса
func TestTgH2Replay(t *testing.T) {
	old := []time.Duration{h2ReplayIdle, h2ReplayCheck, h2ReplayRetry}
	h2ReplayIdle, h2ReplayCheck, h2ReplayRetry = 10*time.Millisecond, 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { h2ReplayIdle, h2ReplayCheck, h2ReplayRetry = old[0], old[1], old[2] })
	var posts int32
	rt := h2Server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			return
		}
		io.ReadAll(r.Body)
		if atomic.AddInt32(&posts, 1) > 1 {
			w.Write([]byte("latedata"))
		}
	})
	rb := h2Roundtrip(t, rt, []byte("KEYKEYKEYpayload........"), 12)
	if string(rb[4:]) != "latedata" {
		t.Fatalf("%q", rb)
	}
}

// HTTP 429 должен дойти до клиента кодом -429
func TestTgH2TransportError(t *testing.T) {
	rt := h2Server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			w.WriteHeader(429)
		}
	})
	rb := h2Roundtrip(t, rt, make([]byte, 24), 8)
	if int32(binary.LittleEndian.Uint32(rb[4:])) != -429 {
		t.Fatalf("%x", rb)
	}
}

func TestTgH2Packet(t *testing.T) {
	f := append([]byte{43, 0, 0, 0}, bytes.Repeat([]byte{5}, 43)...) // 24+16 + 3 padding
	if b, err := h2ReadPacket(bytes.NewReader(f), 0xdd); err != nil || len(b) != 40 {
		t.Fatal(len(b), err)
	}
	if _, err := h2ReadPacket(bytes.NewReader([]byte{1, 1, 2, 3, 4}), 0xef); err == nil {
		t.Fatal("короткий пакет принят")
	}
	if g := tgFrame([]byte{1, 2, 3, 4}, 0xef); !bytes.Equal(g, []byte{1, 1, 2, 3, 4}) {
		t.Fatal(g)
	}
}
