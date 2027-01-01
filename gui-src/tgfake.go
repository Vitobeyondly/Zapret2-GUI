package main

// PROXY protocol и Fake TLS (секрет ee) — порт proxy/fake_tls.py и _read_client_init из TG WS.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"sync"
	"time"
)

var fakeSeen = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

const fakeSkew = 120 // секунд

// fakeFirstSeen: повтор ClientHello — это проверка активным зондом; кэш живёт и после перезапуска прокси
func fakeFirstSeen(r []byte) bool {
	fakeSeen.Lock()
	defer fakeSeen.Unlock()
	now := time.Now()
	for k, exp := range fakeSeen.m {
		if now.After(exp) {
			delete(fakeSeen.m, k)
		}
	}
	if _, ok := fakeSeen.m[string(r)]; ok {
		return false
	}
	if len(fakeSeen.m) >= 65536 {
		for k := range fakeSeen.m {
			delete(fakeSeen.m, k)
			break
		}
	}
	fakeSeen.m[string(r)] = now.Add((2*fakeSkew + 1) * time.Second)
	return true
}

func fakeVerify(h, secret []byte) (random, sid []byte, ok bool) {
	if len(h) < 43 || h[0] != 0x16 || h[5] != 1 {
		return
	}
	random = append([]byte{}, h[11:43]...)
	z := append([]byte{}, h...)
	clear(z[11:43])
	m := hmac.New(sha256.New, secret)
	m.Write(z)
	exp := m.Sum(nil)
	if !hmac.Equal(exp[:28], random[:28]) {
		return
	}
	var ts [4]byte
	for i := range ts {
		ts[i] = random[28+i] ^ exp[28+i]
	}
	if d := time.Now().Unix() - int64(binary.LittleEndian.Uint32(ts[:])); d > fakeSkew || d < -fakeSkew {
		return
	}
	sid = make([]byte, 32)
	if len(h) >= 76 && h[43] == 0x20 {
		copy(sid, h[44:76])
	}
	return random, sid, true
}

// fakeHelloInfo: предложенные шифры и наличие гибридной группы X25519MLKEM768
func fakeHelloInfo(d []byte) (suites map[uint16]bool, mlkem bool) {
	suites = map[uint16]bool{}
	defer func() {
		if recover() != nil { // обрезанный hello — отвечаем обычным X25519
			suites, mlkem = map[uint16]bool{}, false
		}
	}()
	u16 := func(i int) int { return int(binary.BigEndian.Uint16(d[i:])) }
	pos := 5 + 4 + 2 + 32
	pos += 1 + int(d[pos])
	n := u16(pos)
	pos += 2
	for i := pos; i+1 < pos+n; i += 2 {
		suites[uint16(u16(i))] = true
	}
	pos += n
	pos += 1 + int(d[pos])
	end := min(pos+2+u16(pos), len(d))
	for pos += 2; pos+4 <= end; {
		typ, l := u16(pos), u16(pos+2)
		pos += 4
		if typ == 0x33 && pos+2 <= end {
			se := min(pos+2+u16(pos), end)
			for off := pos + 2; off+4 <= se; {
				g, kl := u16(off), u16(off+2)
				off += 4 + kl
				if off <= se && g == 0x11ec && kl == 1216 {
					mlkem = true
				}
			}
		}
		pos += l
	}
	return
}

// fakeServerHello: ServerHello + CCS + одна запись ApplicationData — ровно эту форму проверяет клиент Telegram
func fakeServerHello(secret, random, sid []byte, suites map[uint16]bool, mlkem bool, appdata int) []byte {
	suite := uint16(0x1301)
	for _, s := range []uint16{0x1301, 0x1303, 0x1302} {
		if suites[s] {
			suite = s
			break
		}
	}
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	group, share := uint16(0x1d), k.PublicKey().Bytes()
	if mlkem {
		ct := make([]byte, 1088)
		rand.Read(ct)
		group, share = 0x11ec, append(ct, share...)
	}
	be := binary.BigEndian
	ext := []byte{0, 0x2b, 0, 2, 3, 4}
	ext = be.AppendUint16(ext, 0x33)
	ext = be.AppendUint16(ext, uint16(4+len(share)))
	ext = be.AppendUint16(ext, group)
	ext = be.AppendUint16(ext, uint16(len(share)))
	ext = append(ext, share...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(append(body, byte(len(sid))), sid...)
	body = append(be.AppendUint16(body, suite), 0)
	body = append(be.AppendUint16(body, uint16(len(ext))), ext...)
	msg := append([]byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	out := append(be.AppendUint16([]byte{0x16, 3, 3}, uint16(len(msg))), msg...)
	out = append(out, 0x14, 3, 3, 0, 1, 1)
	if appdata == 0 {
		appdata = 64 + mrand.Intn(97)
	}
	appdata = max(64, min(appdata, 16384))
	rnd := make([]byte, appdata)
	rand.Read(rnd)
	out = append(be.AppendUint16(append(out, 0x17, 3, 3), uint16(appdata)), rnd...)
	m := hmac.New(sha256.New, secret)
	m.Write(random)
	m.Write(out)
	copy(out[11:43], m.Sum(nil))
	return out
}

// fakeFirstAppdata: -1 — мало данных, 0 — записи не будет
func fakeFirstAppdata(d []byte) int {
	for pos := 0; pos+5 <= len(d); {
		n := int(binary.BigEndian.Uint16(d[pos+3:]))
		if d[pos] == 0x17 {
			return n
		}
		if d[pos] != 0x16 && d[pos] != 0x14 {
			return 0
		}
		pos += 5 + n
	}
	return -1
}

type sniffConn struct {
	net.Conn
	got []byte
}

func (s *sniffConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.got = append(s.got, p[:n]...)
	if fakeFirstAppdata(s.got) >= 0 || len(s.got) > 1<<17 {
		return n, io.EOF // рукопожатие не завершаем: нужна только длина записи
	}
	return n, err
}

// fakeProbe: длина первой зашифрованной записи сайта маскировки, 0 — не узнали
func fakeProbe(domain, port string) int {
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(domain, port), 5*time.Second)
	if err != nil {
		return 0
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	s := &sniffConn{Conn: raw}
	tls.Client(s, &tls.Config{ServerName: domain, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	return max(0, fakeFirstAppdata(s.got))
}

type fakeConn struct {
	net.Conn
	left int // остаток текущей записи
}

func (f *fakeConn) Read(p []byte) (int, error) {
	for f.left == 0 {
		var h [5]byte
		if _, err := io.ReadFull(f.Conn, h[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(h[3:]))
		if h[0] == 0x14 {
			if _, err := io.CopyN(io.Discard, f.Conn, int64(n)); err != nil {
				return 0, err
			}
			continue
		}
		if h[0] != 0x17 {
			return 0, io.EOF
		}
		f.left = n
	}
	n, err := f.Conn.Read(p[:min(len(p), f.left)])
	f.left -= n
	return n, err
}

func (f *fakeConn) Write(p []byte) (int, error) {
	var out []byte
	for d := p; len(d) > 0; {
		n := min(len(d), 16384)
		out = append(append(out, 0x17, 3, 3, byte(n>>8), byte(n)), d[:n]...)
		d = d[n:]
	}
	if _, err := f.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// fakeMask отдаёт непрошедшего проверку на настоящий сайт
func fakeMask(c net.Conn, first []byte, domain string) {
	up, err := net.DialTimeout("tcp", net.JoinHostPort(domain, "443"), 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	c.SetDeadline(time.Time{})
	if _, err := up.Write(first); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
	c.Close()
	up.Close()
	<-done
}

// clientInit читает 64 байта obfuscated2 (при необходимости через PROXY-заголовок и Fake TLS); nil — клиент обслужен или отвалился
func (rt *tgRT) clientInit(c net.Conn) (net.Conn, []byte) {
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	if rt.cfg.PP {
		var line []byte
		for b := [1]byte{}; len(line) < 256 && b[0] != '\n'; line = append(line, b[0]) {
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return c, nil
			}
		}
		if !bytes.HasPrefix(line, []byte("PROXY ")) {
			rt.vlog("ожидался PROXY-заголовок")
		}
	}
	h := make([]byte, 64)
	if _, err := io.ReadFull(c, h[:1]); err != nil {
		return c, nil
	}
	mask := rt.cfg.FTLS
	switch {
	case mask == "":
		if _, err := io.ReadFull(c, h[1:]); err != nil {
			return c, nil
		}
		return c, h
	case h[0] != 0x16:
		fmt.Fprintf(c, "HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", mask)
		return c, nil
	}
	hdr := []byte{0x16, 0, 0, 0, 0}
	if _, err := io.ReadFull(c, hdr[1:]); err != nil {
		return c, nil
	}
	hello := append(hdr, make([]byte, binary.BigEndian.Uint16(hdr[3:]))...)
	if _, err := io.ReadFull(c, hello[5:]); err != nil {
		return c, nil
	}
	random, sid, ok := fakeVerify(hello, rt.secret)
	if !ok || !fakeFirstSeen(random) {
		rt.vlog("Fake TLS: проверка не пройдена, отдаём на %s", mask)
		fakeMask(c, hello, mask)
		return c, nil
	}
	suites, mlkem := fakeHelloInfo(hello)
	rt.mu.Lock()
	appdata := rt.appdata
	rt.mu.Unlock()
	time.Sleep(time.Duration(8+mrand.Intn(17)) * time.Millisecond)
	if _, err := c.Write(fakeServerHello(rt.secret, random, sid, suites, mlkem, appdata)); err != nil {
		return c, nil
	}
	f := &fakeConn{Conn: c}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(f, h); err != nil {
		return f, nil
	}
	return f, h
}
