package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type tgCfg struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Key     string `json:"key"`
	DC      string `json:"dc"`
	CF      bool   `json:"cf"`
	CFDom   string `json:"cfdom"`
	NoH2    bool   `json:"noh2"`
	Wk      string `json:"wk"`
	NoTLS   bool   `json:"notls"`
	Buf     int    `json:"buf"`
	Pool    int    `json:"pool"`
	Verbose bool   `json:"verbose"`
	Auto    bool   `json:"auto"`
	FTLS    string `json:"ftls"`
	PP      bool   `json:"pp"`
}

type tgExtra struct {
	Host    string
	DC      string
	CF      bool
	CFDom   string
	NoH2    bool
	Wk      string
	NoTLS   bool
	Buf     int
	Pool    int
	Verbose bool
	Set     bool
	FTLS    string
	PP      bool
}

const tgDefDC = "2:149.154.167.220\n4:149.154.167.220"

func tgDeobf(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasSuffix(s, ".com") {
		return ""
	}
	p := strings.TrimSuffix(s, ".com")
	n := 0
	for _, c := range p {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			n++
		}
	}
	b := []byte(p)
	for i, c := range b {
		base := byte(0)
		if c >= 'a' && c <= 'z' {
			base = 'a'
		} else if c >= 'A' && c <= 'Z' {
			base = 'A'
		}
		if base != 0 {
			b[i] = base + byte((int(c-base)-n%26+26)%26)
		}
	}
	return string(b) + ".co.uk"
}

func tgDecode(l []string) (o []string) {
	for _, x := range l {
		if d := tgDeobf(x); d != "" && domRe.MatchString(d) {
			o = append(o, d)
		}
	}
	return
}

// tgEnc — список из config.py TG WS
var tgEnc = []string{"virkgj.com", "vmmzovy.com", "mkuosckvso.com", "zaewayzmplad.com", "twdmbzcm.com", "awzwsldi.com", "clngqrflngqin.com", "tjacxbqtj.com", "bxaxtxmrw.com", "dmohrsgmohcrwb.com", "vwbmtmoi.com", "khgrre.com", "ulihssf.com", "tmhqsdqmfpmk.com", "xwuwoqbm.com", "orgcnunpj.com", "zhkuldz.com", "zypoljnslxa.com", "efabnxaowuzs.com", "zaftuzsftqdq.com"}

var tgTCPPort = "443"

var tgIPs = map[int]string{1: "149.154.175.50", 2: "149.154.167.51", 3: "149.154.175.100", 4: "149.154.167.91", 5: "149.154.171.5", 203: "91.105.192.100"}

var tg struct {
	mu     sync.Mutex
	ln     net.Listener
	stop   func()
	conns  map[net.Conn]bool
	active int32
	total  uint64
	last   string
}

func tgGet() tgCfg {
	s := readState()
	x := s.TgX
	c := tgCfg{Host: x.Host, Port: s.TgPort, DC: x.DC, CF: x.CF, CFDom: x.CFDom, NoH2: x.NoH2, Wk: x.Wk, NoTLS: x.NoTLS, Buf: x.Buf, Pool: x.Pool, Verbose: x.Verbose, Auto: s.TgAuto, FTLS: x.FTLS, PP: x.PP}
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port < 1 || c.Port > 65535 {
		c.Port = 1443
	}
	if strings.TrimSpace(c.DC) == "" {
		c.DC = tgDefDC
	}
	if c.Buf < 16 || c.Buf > 4096 {
		c.Buf = 256
	}
	if !x.Set {
		c.Pool, c.CF = 4, true
	}
	if c.Pool < 0 || c.Pool > 16 {
		c.Pool = 4
	}
	if b, err := hex.DecodeString(s.TgSecret); err == nil && len(b) == 16 {
		c.Key = s.TgSecret
	} else {
		b := make([]byte, 16)
		rand.Read(b)
		c.Key = hex.EncodeToString(b)
		s.TgSecret = c.Key
		writeState(s)
	}
	return c
}

var domRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

func tgDomains(s string) ([]string, error) {
	var out []string
	for _, d := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		if !domRe.MatchString(d) || len(d) > 253 {
			return nil, errors.New("некорректный домен: " + d)
		}
		out = append(out, d)
	}
	if len(out) > 10 {
		return nil, errors.New("слишком много доменов")
	}
	return out, nil
}

func tgDCMap(s string) (map[int]string, error) {
	m := map[int]string{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		p := strings.SplitN(l, ":", 2)
		n, err := strconv.Atoi(strings.TrimSpace(p[0]))
		if len(p) != 2 || err != nil || n < 1 || n > 5 && n != 203 || net.ParseIP(strings.TrimSpace(p[1])) == nil {
			return nil, errors.New("строка таблицы DC: " + l + " (нужен формат номер:IP)")
		}
		m[n] = strings.TrimSpace(p[1])
	}
	return m, nil
}

func tgSet(js string) error {
	var c tgCfg
	if err := json.Unmarshal([]byte(js), &c); err != nil {
		return errors.New("некорректные настройки")
	}
	if net.ParseIP(c.Host) == nil {
		return errors.New("некорректный IP-адрес")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("порт должен быть от 1 до 65535")
	}
	if b, err := hex.DecodeString(c.Key); err != nil || len(b) != 16 {
		return errors.New("ключ: 32 hex-символа")
	}
	if _, err := tgDCMap(c.DC); err != nil {
		return err
	}
	if _, err := tgDomains(c.CFDom); err != nil {
		return err
	}
	if _, err := tgDomains(c.Wk); err != nil {
		return err
	}
	c.FTLS = strings.ToLower(strings.TrimSpace(c.FTLS))
	if c.FTLS != "" && (!domRe.MatchString(c.FTLS) || len(c.FTLS) > 253) {
		return errors.New("некорректный домен Fake TLS")
	}
	if c.Buf < 16 || c.Buf > 4096 {
		return errors.New("буфер: 16–4096 КБ")
	}
	if c.Pool < 0 || c.Pool > 16 {
		return errors.New("пул: 0–16")
	}
	s := readState()
	s.TgPort, s.TgSecret, s.TgAuto = c.Port, strings.ToLower(c.Key), c.Auto
	s.TgX = tgExtra{c.Host, c.DC, c.CF, c.CFDom, c.NoH2, c.Wk, c.NoTLS, c.Buf, c.Pool, c.Verbose, true, c.FTLS, c.PP}
	writeState(s)
	if tgRunning() {
		tgStop()
		return tgStart()
	}
	return nil
}

// tgLinkHost: при 0.0.0.0 в ссылке — адрес устройства в сети, как get_link_host в TG WS (UDP-connect пакетов не шлёт).
func tgLinkHost(h string) string {
	if h != "0.0.0.0" && h != "::" {
		return h
	}
	if c, err := net.Dial("udp4", "8.8.8.8:80"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
			return a.IP.String()
		}
	}
	return "127.0.0.1"
}

func tgLink(c tgCfg) string {
	sec := "dd" + c.Key
	if c.FTLS != "" {
		sec = "ee" + c.Key + hex.EncodeToString([]byte(c.FTLS))
	}
	return fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s", tgLinkHost(c.Host), c.Port, sec)
}

func tgRunning() bool { tg.mu.Lock(); defer tg.mu.Unlock(); return tg.ln != nil }

func tgStart() error {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	if tg.ln != nil {
		return nil
	}
	cfg := tgGet()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("не удалось слушать %s:%d: %v", cfg.Host, cfg.Port, err)
	}
	tg.ln, tg.conns, tg.last = ln, map[net.Conn]bool{}, ""
	secret, _ := hex.DecodeString(cfg.Key)
	rt := newTgRT(cfg, secret)
	tg.stop = rt.close
	rt.start()
	go rt.serve(ln, addr)
	logf("Telegram прокси запущен на %s:%d", cfg.Host, cfg.Port)
	return nil
}

func (rt *tgRT) serve(ln net.Listener, addr string) {
	fails := 0
	for {
		c, err := ln.Accept()
		tg.mu.Lock()
		if tg.ln != ln {
			tg.mu.Unlock()
			if err == nil {
				c.Close()
			}
			return
		}
		if err != nil {
			tg.mu.Unlock()
			// умерший слушающий сокет поднимаем заново, как watchdog в TG WS
			if fails++; fails < 5 && !errors.Is(err, net.ErrClosed) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			ln.Close()
			time.Sleep(time.Second)
			tg.mu.Lock()
			if tg.ln != ln {
				tg.mu.Unlock()
				return
			}
			nl, e := net.Listen("tcp", addr)
			if e != nil {
				tg.ln = nil
				tg.last = e.Error()
				tg.mu.Unlock()
				rt.close()
				logf("Telegram прокси: не удалось перезапустить порт: %v", e)
				return
			}
			tg.ln, ln, fails = nl, nl, 0
			tg.mu.Unlock()
			logf("Telegram прокси: слушающий порт перезапущен")
			continue
		}
		fails = 0
		tg.conns[c] = true
		tg.mu.Unlock()
		go func() {
			atomic.AddInt32(&tg.active, 1)
			atomic.AddUint64(&tg.total, 1)
			rt.handle(c)
			c.Close()
			atomic.AddInt32(&tg.active, -1)
			tg.mu.Lock()
			delete(tg.conns, c)
			tg.mu.Unlock()
		}()
	}
}

func tgStop() {
	tg.mu.Lock()
	if tg.ln != nil {
		tg.ln.Close()
		tg.ln = nil
		if tg.stop != nil {
			tg.stop()
		}
		for c := range tg.conns {
			c.Close()
		}
		logf("Telegram прокси остановлен")
	}
	tg.mu.Unlock()
}

func tgFail(f string, a ...any) {
	tg.mu.Lock()
	tg.last = fmt.Sprintf(f, a...)
	tg.mu.Unlock()
}

func ctr(key, iv []byte) cipher.Stream {
	b, _ := aes.NewCipher(key)
	return cipher.NewCTR(b, iv)
}

func skip(s cipher.Stream, n int) { z := make([]byte, n); s.XORKeyStream(z, z) }

func rev(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

type tgCiphers struct{ cltDec, cltEnc, tgEnc, tgDec cipher.Stream }

func tgParse(h, secret []byte) (tag []byte, idx int16, c tgCiphers, ok bool) {
	k := sha256.Sum256(append(append([]byte{}, h[8:40]...), secret...))
	dec := ctr(k[:], h[40:56])
	pl := make([]byte, 64)
	dec.XORKeyStream(pl, h)
	tag = pl[56:60]
	if !(bytes.Equal(tag, []byte{0xef, 0xef, 0xef, 0xef}) || bytes.Equal(tag, []byte{0xee, 0xee, 0xee, 0xee}) || bytes.Equal(tag, []byte{0xdd, 0xdd, 0xdd, 0xdd})) {
		return
	}
	idx = int16(binary.LittleEndian.Uint16(pl[60:62]))
	r := rev(h[8:56])
	ke := sha256.Sum256(append(append([]byte{}, r[:32]...), secret...))
	c.cltDec, c.cltEnc = dec, ctr(ke[:], r[32:48])
	ok = true
	return
}

func tgRelay(tag []byte, idx int16, c *tgCiphers) []byte {
	b := make([]byte, 64)
	for {
		rand.Read(b)
		h := string(b[:4])
		if b[0] == 0xef || h == "HEAD" || h == "POST" || h == "GET " || h == "\xee\xee\xee\xee" || h == "\xdd\xdd\xdd\xdd" || h == "\x16\x03\x01\x02" || h == "OPTI" || bytes.Equal(b[4:8], []byte{0, 0, 0, 0}) {
			continue
		}
		break
	}
	ks := make([]byte, 64)
	ctr(b[8:40], b[40:56]).XORKeyStream(ks, ks)
	tail := make([]byte, 8)
	copy(tail, tag)
	binary.LittleEndian.PutUint16(tail[4:], uint16(idx))
	rand.Read(tail[6:])
	for i := 0; i < 8; i++ {
		b[56+i] = tail[i] ^ ks[56+i]
	}
	c.tgEnc = ctr(b[8:40], b[40:56])
	skip(c.tgEnc, 64)
	r := rev(b[8:56])
	c.tgDec = ctr(r[:32], r[32:48])
	return b
}

// tgSplit режет поток на MTProto-пакеты (MsgSplitter TG WS). off — длина непонятна: дальше поток идёт как есть.
func tgSplit(buf []byte, abridged bool) (pk [][]byte, rest []byte, off bool) {
	for len(buf) > 0 {
		var hdr, n int
		if abridged {
			hdr = 1
			if b := buf[0] & 0x7f; b == 0x7f {
				if len(buf) < 4 {
					break
				}
				hdr, n = 4, (int(buf[1])|int(buf[2])<<8|int(buf[3])<<16)*4
			} else {
				n = int(b) * 4
			}
		} else {
			if len(buf) < 4 {
				break
			}
			hdr, n = 4, int(binary.LittleEndian.Uint32(buf)&0x7fffffff)
		}
		if n <= 0 || n > 16<<20 {
			return append(pk, buf), nil, true
		}
		if len(buf) < hdr+n {
			break
		}
		pk = append(pk, buf[:hdr+n])
		buf = buf[hdr+n:]
	}
	return pk, buf, false
}

type wsConn struct {
	c  net.Conn
	r  *bufio.Reader
	mu sync.Mutex
	at time.Time
}

func wsFrame(out []byte, op byte, p []byte) []byte {
	out = append(out, 0x80|op)
	switch n := len(p); {
	case n < 126:
		out = append(out, 0x80|byte(n))
	case n < 65536:
		out = append(out, 0x80|126, byte(n>>8), byte(n))
	default:
		out = append(out, 0x80|127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	var m [4]byte
	rand.Read(m[:])
	out = append(out, m[:]...)
	s := len(out)
	out = append(out, p...)
	for i := range p {
		out[s+i] ^= m[i&3]
	}
	return out
}

func (w *wsConn) flush(b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.c.Write(b)
	return err
}

func (w *wsConn) write(op byte, p []byte) error { return w.flush(wsFrame(nil, op, p)) }

// sendBatch — все кадры одной записью, как send_batch в TG WS
func (w *wsConn) sendBatch(parts [][]byte) error {
	var b []byte
	for _, p := range parts {
		b = wsFrame(b, 2, p)
	}
	return w.flush(b)
}

func (w *wsConn) close() {
	w.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	w.write(8, nil)
	w.c.Close()
}

// alive: закрытие или FIN от сервера — мёртвое; присланный ping живое соединение не бракует
func (w *wsConn) alive() bool {
	w.c.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
	b, err := w.r.Peek(1)
	w.c.SetReadDeadline(time.Time{})
	if err == nil {
		return b[0]&0x0f != 8
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (w *wsConn) send(p []byte) error { return w.write(2, p) }

func (w *wsConn) recv() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return nil, err
		}
		fin, op, n := h[0]&0x80 != 0, h[0]&0x0f, uint64(h[1]&0x7f)
		if n == 126 {
			var e [2]byte
			if _, err := io.ReadFull(w.r, e[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(e[:]))
		} else if n == 127 {
			var e [8]byte
			if _, err := io.ReadFull(w.r, e[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(e[:])
		}
		if n > 16<<20 {
			return nil, errors.New("кадр слишком велик")
		}
		var m [4]byte
		masked := h[1]&0x80 != 0
		if masked {
			if _, err := io.ReadFull(w.r, m[:]); err != nil {
				return nil, err
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(w.r, p); err != nil {
			return nil, err
		}
		if masked {
			for i := range p {
				p[i] ^= m[i%4]
			}
		}
		switch op {
		case 8:
			return nil, io.EOF
		case 9:
			w.write(10, p)
		case 10:
		default:
			msg = append(msg, p...)
			if fin {
				return msg, nil
			}
		}
	}
}

// tgIsErr: пакет DC из одного 4-байтного отрицательного кода (-404, -429...). Только для лога: клиент получает его как есть.
func tgIsErr(p []byte, t byte) bool {
	if t == 0xef {
		return len(p) == 5 && p[0] == 1 && p[3] == 0xff && p[4] == 0xff
	}
	return len(p) == 8 && p[0] == 4 && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[6] == 0xff && p[7] == 0xff
}

func (rt *tgRT) handle(c net.Conn) {
	rt.sockOpts(c)
	c, h := rt.clientInit(c)
	if h == nil {
		return
	}
	tag, idx, ci, ok := tgParse(h, rt.secret)
	if !ok {
		tgFail("клиент с неверным ключом")
		c.SetReadDeadline(time.Now().Add(10 * time.Second)) // не обрываем сразу, чтобы не выдавать себя
		io.Copy(io.Discard, io.LimitReader(c, 1<<16))
		return
	}
	media, dc := idx < 0, int(idx)
	if dc < 0 {
		dc = -dc
	}
	test := dc >= 10000
	if test {
		dc -= 10000
	}
	nidx := int16(dc)
	if media {
		nidx = -nidx
	}
	relay := tgRelay(tag, nidx, &ci)
	if w := rt.wsGet(dc, media, test); w != nil { // прямой WS — только готовый из пула, как в TG WS
		rt.vlog("DC%d media=%v через WebSocket", dc, media)
		if w.send(relay) != nil {
			w.c.Close()
			return
		}
		rt.bridgeWS(c, w, tag, dc, &ci, true)
		return
	}
	rt.fallback(c, relay, tag, dc, media, test, &ci)
}

func (rt *tgRT) bridgeWS(c net.Conn, w *wsConn, tag []byte, dc int, ci *tgCiphers, split bool) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		buf, pend := make([]byte, 65536), []byte{}
		for {
			n, err := c.Read(buf)
			if n > 0 {
				p := make([]byte, n)
				ci.cltDec.XORKeyStream(p, buf[:n])
				pk := [][]byte{p}
				if split {
					var off bool
					pk, pend, off = tgSplit(append(pend, p...), tag[0] == 0xef)
					pend = append([]byte{}, pend...)
					split = !off
				}
				for i, q := range pk {
					e := make([]byte, len(q))
					ci.tgEnc.XORKeyStream(e, q)
					pk[i] = e
				}
				if len(pk) > 0 && w.sendBatch(pk) != nil {
					return
				}
			}
			if err != nil {
				if err == io.EOF && len(pend) > 0 { // остаток неполного пакета отдаём, как flush в TG WS
					ci.tgEnc.XORKeyStream(pend, pend)
					w.send(pend)
				}
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			p, err := w.recv()
			if err != nil {
				return
			}
			ci.tgDec.XORKeyStream(p, p)
			if tgIsErr(p, tag[0]) {
				rt.vlog("DC%d вернул ошибку транспорта %d", dc, int32(binary.LittleEndian.Uint32(p[len(p)-4:])))
			}
			ci.cltEnc.XORKeyStream(p, p)
			if _, err := c.Write(p); err != nil {
				return
			}
		}
	}()
	<-done
	w.close()
	c.Close()
	<-done
}

func bridgeTCP(c, s net.Conn, ci *tgCiphers) {
	done := make(chan struct{}, 2)
	forward := func(dst, src net.Conn, dec, enc cipher.Stream) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65536)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				dec.XORKeyStream(buf[:n], buf[:n])
				enc.XORKeyStream(buf[:n], buf[:n])
				if _, e := dst.Write(buf[:n]); e != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go forward(s, c, ci.cltDec, ci.tgEnc)
	go forward(c, s, ci.tgDec, ci.cltEnc)
	<-done
	s.Close()
	c.Close()
	<-done
}

func tgTest(kind string) error {
	c := tgGet()
	var host, path string
	switch kind {
	case "worker":
		d, _ := tgDomains(c.Wk)
		if len(d) == 0 {
			return errors.New("не указаны домены Worker")
		}
		host, path = d[0], "/apiws?dst="+tgIPs[2]+"&dc=2&media=0"
	default:
		d, _ := tgDomains(c.CFDom)
		if len(d) == 0 {
			d = tgFetchDef()
		}
		if len(d) == 0 {
			d = tgDecode(tgEnc)
		}
		host, path = "kws2."+d[0], "/apiws"
	}
	w, err := wsDial(host, "", path, "", !c.NoTLS, 10*time.Second)
	if err != nil {
		return fmt.Errorf("%s: %v", host, err)
	}
	w.c.Close()
	return nil
}

func tgState() map[string]any {
	tg.mu.Lock()
	last := tg.last
	tg.mu.Unlock()
	c := tgGet()
	return map[string]any{"running": tgRunning(), "cfg": c, "link": tgLink(c),
		"active": atomic.LoadInt32(&tg.active), "total": atomic.LoadUint64(&tg.total), "err": last}
}
