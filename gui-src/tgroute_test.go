package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTgPoolAndFronting(t *testing.T) {
	seen := make(chan *http.Request, 16)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "sprinthost.ru" { // прямой SNI «заблокирован»
			w.WriteHeader(403)
			return
		}
		seen <- r
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		io.Copy(io.Discard, c)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	wsPort443, wsTLSBase = port, &tls.Config{RootCAs: roots}
	defer func() { wsPort443, wsTLSBase = "443", nil }()
	rt := newTgRT(tgCfg{Pool: 1, DC: "2:127.0.0.1"}, nil)
	defer func() { // дозвон должен закончиться до восстановления хуков
		rt.close()
		for busy := true; busy; time.Sleep(10 * time.Millisecond) {
			busy = false
			rt.mu.Lock()
			for _, b := range rt.pool {
				busy = busy || b.filling
			}
			rt.mu.Unlock()
		}
	}()
	if rt.wsGet(2, false, false) != nil {
		t.Fatal("пустой пул не должен ждать дозвона")
	}
	select {
	case r := <-seen:
		if r.Host != "kws2.web.telegram.org" || r.Header.Get("Origin") != "" || r.Header.Get("User-Agent") != "" {
			t.Fatal(r.Host, r.Header)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("пул не пополнился")
	}
	for i := 0; i < 100; i++ {
		if w := rt.wsGet(2, false, false); w != nil {
			w.c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("нет соединения в пуле")
}

func TestTgDomainsLists(t *testing.T) {
	if n := len(tgDecode(tgEnc)); n != 20 {
		t.Fatal(n)
	}
	if tgParseList("virkgj.com\nvmmzovy.com\n") != nil || len(tgParseList("# x\nvirkgj.com\nvmmzovy.com\nmkuosckvso.com\n")) != 3 {
		t.Fatal("порог в 3 домена")
	}
	if len(wsDomains(2, false)) != 1 || !strings.HasPrefix(wsDomains(203, true)[0], "kws2-1.") {
		t.Fatal("wsDomains")
	}
}

func TestTgFakeTLS(t *testing.T) {
	secret := bytes.Repeat([]byte{3}, 16)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 32)
	body = append(body, bytes.Repeat([]byte{9}, 32)...)
	body = append(body, 0, 2, 0x13, 0x01, 1, 0, 0, 0)
	rand.Read(body[35:67]) // session id разный в каждом прогоне
	msg := append([]byte{1, 0, 0, byte(len(body))}, body...)
	hello := append([]byte{0x16, 3, 1, 0, byte(len(msg))}, msg...)
	m := hmac.New(sha256.New, secret)
	m.Write(hello)
	sum := m.Sum(nil)
	var ts [4]byte
	binary.LittleEndian.PutUint32(ts[:], uint32(time.Now().Unix()))
	for i := range ts {
		sum[28+i] ^= ts[i]
	}
	copy(hello[11:43], sum)

	rt := newTgRT(tgCfg{FTLS: "example.test", PP: true}, secret)
	defer rt.close()
	a, b := net.Pipe()
	got := make(chan []byte, 1)
	go func() { _, h := rt.clientInit(b); got <- h }()
	a.SetDeadline(time.Now().Add(3 * time.Second))
	a.Write([]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"))
	a.Write(hello)
	var hd [5]byte
	io.ReadFull(a, hd[:])
	sh := append(append([]byte{}, hd[:]...), make([]byte, binary.BigEndian.Uint16(hd[3:]))...)
	io.ReadFull(a, sh[5:])
	rest := make([]byte, 6+5)
	io.ReadFull(a, rest)
	app := make([]byte, binary.BigEndian.Uint16(rest[9:]))
	io.ReadFull(a, app)
	all := append(append(sh, rest...), app...)
	rnd := append([]byte{}, all[11:43]...)
	clear(all[11:43])
	m = hmac.New(sha256.New, secret)
	m.Write(sum)
	m.Write(all)
	if !bytes.Equal(m.Sum(nil), rnd) {
		t.Fatal("HMAC ответа не сходится")
	}
	init := bytes.Repeat([]byte{5}, 64)
	(&fakeConn{Conn: a}).Write(init)
	if !bytes.Equal(<-got, init) {
		t.Fatal("init через TLS не прочитан")
	}
	if fakeFirstSeen(sum) {
		t.Fatal("повтор принят")
	}
}
