package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
}

const tgDefDC = "2:149.154.167.220\n4:149.154.167.220"

var tgDef = struct {
	sync.RWMutex
	list []string
}{list: tgDecode([]string{"virkgj.com", "vmmzovy.com", "mkuosckvso.com", "zaewayzmplad.com", "twdmbzcm.com"})}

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

func tgDefaults() []string {
	tgDef.RLock()
	defer tgDef.RUnlock()
	return append([]string{}, tgDef.list...)
}

func tgFetchDef() {
	rq, _ := http.NewRequest("GET", "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/refs/heads/main/.github/cfproxy-domains.txt", nil)
	rq.Header.Set("User-Agent", "ZapretGUI")
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(rq)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var l []string
	for _, x := range strings.Split(string(b), "\n") {
		if x = strings.TrimSpace(x); x != "" && !strings.HasPrefix(x, "#") {
			l = append(l, x)
		}
	}
	if d := tgDecode(l); len(d) > 0 {
		tgDef.Lock()
		tgDef.list = d
		tgDef.Unlock()
	}
}

var tgTCPPort = "443"

var tgIPs = map[int]string{1: "149.154.175.50", 2: "149.154.167.51", 3: "149.154.175.100", 4: "149.154.167.91", 5: "149.154.171.5", 203: "91.105.192.100"}

var tg struct {
	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]bool
	active int32
	total  uint64
	last   string
}

func tgGet() tgCfg {
	s := readState()
	x := s.TgX
	c := tgCfg{Host: x.Host, Port: s.TgPort, DC: x.DC, CF: x.CF, CFDom: x.CFDom, NoH2: x.NoH2, Wk: x.Wk, NoTLS: x.NoTLS, Buf: x.Buf, Pool: x.Pool, Verbose: x.Verbose, Auto: s.TgAuto}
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
	if c.Buf < 16 || c.Buf > 4096 {
		return errors.New("буфер: 16–4096 КБ")
	}
	if c.Pool < 0 || c.Pool > 16 {
		return errors.New("пул: 0–16")
	}
	s := readState()
	s.TgPort, s.TgSecret, s.TgAuto = c.Port, strings.ToLower(c.Key), c.Auto
	s.TgX = tgExtra{c.Host, c.DC, c.CF, c.CFDom, c.NoH2, c.Wk, c.NoTLS, c.Buf, c.Pool, c.Verbose, true}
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
	return fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=dd%s", tgLinkHost(c.Host), c.Port, c.Key)
}

func tgRunning() bool { tg.mu.Lock(); defer tg.mu.Unlock(); return tg.ln != nil }

func tgStart() error {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	if tg.ln != nil {
		return nil
	}
	cfg := tgGet()
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return fmt.Errorf("не удалось слушать %s:%d: %v", cfg.Host, cfg.Port, err)
	}
	tg.ln, tg.conns, tg.last = ln, map[net.Conn]bool{}, ""
	secret, _ := hex.DecodeString(cfg.Key)
	rt := &tgRT{cfg: cfg, secret: secret, pool: map[string]*tgPool{}}
	rt.dcs, _ = tgDCMap(cfg.DC)
	rt.cf, _ = tgDomains(cfg.CFDom)
	rt.wk, _ = tgDomains(cfg.Wk)
	if cfg.CF && len(rt.cf) == 0 {
		go tgFetchDef()
	}
	for dc, ip := range rt.dcs { // прогрев пула, как warmup в TG WS: первое соединение не ждёт TLS+WS
		for _, n := range []string{"kws%d.%s", "kws%d-1.%s"} {
			rt.fromPool(fmt.Sprintf(n, dc, "web.telegram.org"), ip)
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					rt.closePool()
					return
				}
				time.Sleep(100 * time.Millisecond) // временная ошибка приёма не должна глушить прокси при открытом сокете
				continue
			}
			tg.mu.Lock()
			if tg.ln != ln {
				tg.mu.Unlock()
				c.Close()
				return
			}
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
	}()
	logf("Telegram прокси запущен на %s:%d", cfg.Host, cfg.Port)
	return nil
}

func tgStop() {
	tg.mu.Lock()
	if tg.ln != nil {
		tg.ln.Close()
		tg.ln = nil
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
		if b[0] == 0xef || h == "HEAD" || h == "POST" || h == "GET " || h == "\xee\xee\xee\xee" || h == "\xdd\xdd\xdd\xdd" || h == "\x16\x03\x01\x02" || bytes.Equal(b[4:8], []byte{0, 0, 0, 0}) {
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

func tgSplit(buf []byte, abridged bool) (pk [][]byte, rest []byte) {
	for len(buf) > 0 {
		var total int
		if abridged {
			b := buf[0] & 0x7f
			if b == 0x7f {
				if len(buf) < 4 {
					break
				}
				total = 4 + (int(buf[1])|int(buf[2])<<8|int(buf[3])<<16)*4
			} else {
				total = 1 + int(b)*4
			}
		} else {
			if len(buf) < 4 {
				break
			}
			total = 4 + int(binary.LittleEndian.Uint32(buf)&0x7fffffff)
		}
		if total > 16<<20 {
			return append(pk, buf), nil
		}
		if len(buf) < total {
			break
		}
		pk = append(pk, buf[:total])
		buf = buf[total:]
	}
	return pk, buf
}

type wsConn struct {
	c  net.Conn
	r  *bufio.Reader
	mu sync.Mutex
	at time.Time
}

var errRedirect = errors.New("redirect")

func wsDial(host, ip, path string, useTLS bool) (*wsConn, error) {
	addr, port := host, "443"
	if ip != "" {
		addr = ip
	}
	if !useTLS {
		port = "80"
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(addr, port), 6*time.Second)
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	var t net.Conn = raw
	if useTLS {
		tc := tls.Client(raw, &tls.Config{ServerName: host})
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		t = tc
	}
	k := make([]byte, 16)
	rand.Read(k)
	fmt.Fprintf(t, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: https://web.telegram.org\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\n\r\n", path, host, base64.StdEncoding.EncodeToString(k))
	br := bufio.NewReader(t)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if resp.StatusCode != 101 {
		raw.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, errRedirect
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw.SetDeadline(time.Time{})
	return &wsConn{c: t, r: br, at: time.Now()}, nil
}

func (w *wsConn) write(op byte, p []byte) error {
	h := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		h = append(h, 0x80|byte(n))
	case n < 65536:
		h = append(h, 0x80|126, byte(n>>8), byte(n))
	default:
		h = append(h, 0x80|127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	m := make([]byte, 4)
	rand.Read(m)
	d := make([]byte, len(p))
	for i := range p {
		d[i] = p[i] ^ m[i%4]
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.c.Write(append(append(h, m...), d...))
	return err
}

func (w *wsConn) alive() bool {
	w.c.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
	_, err := w.r.Peek(1)
	w.c.SetReadDeadline(time.Time{})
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

type tgPool struct {
	mu      sync.Mutex
	items   []*wsConn
	filling bool
}

type tgRT struct {
	cfg    tgCfg
	secret []byte
	dcs    map[int]string
	cf, wk []string
	mu     sync.Mutex
	pool   map[string]*tgPool
	closed bool
	bad    sync.Map // host|ip -> time.Time: до этого момента не пробуем
}

const tgCool = 15 * time.Second // кулдаун неудавшегося хоста; длиннее — один сбой отключает маршрут на минуту

func (rt *tgRT) cool(host, ip string) bool {
	t, ok := rt.bad.Load(host + "|" + ip)
	return ok && time.Now().Before(t.(time.Time))
}

func (rt *tgRT) vlog(f string, a ...any) {
	if rt.cfg.Verbose {
		logf("TG: "+f, a...)
	}
}

func (rt *tgRT) closePool() {
	rt.mu.Lock()
	rt.closed = true
	for _, p := range rt.pool {
		p.mu.Lock()
		for _, w := range p.items {
			w.c.Close()
		}
		p.items = nil
		p.mu.Unlock()
	}
	rt.mu.Unlock()
}

func (rt *tgRT) fromPool(host, ip string) *wsConn {
	if rt.cfg.Pool == 0 {
		return nil
	}
	key := host + "|" + ip
	rt.mu.Lock()
	p := rt.pool[key]
	if p == nil {
		p = &tgPool{}
		rt.pool[key] = p
	}
	rt.mu.Unlock()
	p.mu.Lock()
	var got *wsConn
	for len(p.items) > 0 && got == nil {
		w := p.items[0]
		p.items = p.items[1:]
		if time.Since(w.at) < 100*time.Second && w.alive() {
			got = w
		} else {
			w.c.Close()
		}
	}
	start := !p.filling
	p.filling = true
	p.mu.Unlock()
	if start {
		go func() {
			for {
				rt.mu.Lock()
				closed := rt.closed
				rt.mu.Unlock()
				p.mu.Lock()
				stop := closed || len(p.items) >= rt.cfg.Pool
				if stop {
					p.filling = false
					p.mu.Unlock()
					return
				}
				p.mu.Unlock()
				if rt.cool(host, ip) {
					p.mu.Lock()
					p.filling = false
					p.mu.Unlock()
					return
				}
				w, err := wsDial(host, ip, "/apiws", true)
				if err != nil {
					rt.bad.Store(key, time.Now().Add(tgCool))
					p.mu.Lock()
					p.filling = false
					p.mu.Unlock()
					return
				}
				p.mu.Lock()
				p.items = append(p.items, w)
				p.mu.Unlock()
			}
		}()
	}
	return got
}

type tgLinkC struct {
	ws  *wsConn
	tc  net.Conn
	key string // host|ip прямого WS — чтобы отключить его после ошибки DC
}

func (l *tgLinkC) close() {
	if l.ws != nil {
		l.ws.c.Close()
	}
	if l.tc != nil {
		l.tc.Close()
	}
}

// h2 (если не nil) вызывается после прямого WS и Worker, перед CF-WS — как в TG WS; true = соединение уже обслужено.
func (rt *tgRT) connect(dc int, media bool, relay []byte, h2 func() bool) (*tgLinkC, string) {
	names := []string{"kws%d.%s", "kws%d-1.%s"}
	if media {
		names[0], names[1] = names[1], names[0]
	}
	try := func(host, ip, path string, useTLS, pooled bool) *tgLinkC {
		var w *wsConn
		if rt.cool(host, ip) {
			return nil
		}
		if pooled {
			w = rt.fromPool(host, ip)
		}
		if w != nil && w.send(relay) == nil {
			return &tgLinkC{ws: w, key: host + "|" + ip}
		}
		w, err := wsDial(host, ip, path, useTLS)
		if err != nil {
			rt.bad.Store(host+"|"+ip, time.Now().Add(tgCool))
			rt.vlog("DC%d %s: %v", dc, host, err)
			tgFail("%s: %v", host, err)
			return nil
		}
		if w.send(relay) != nil {
			w.c.Close()
			return nil
		}
		return &tgLinkC{ws: w, key: host + "|" + ip}
	}
	ip, ok := rt.dcs[dc]
	if !ok && dc != 203 {
		ip, ok = "149.154.167.220", true
	}
	wn := dc
	if dc == 203 {
		wn = 2 // как ws_domains в TG WS
	}
	for _, n := range names {
		if !ok {
			break
		}
		if l := try(fmt.Sprintf(n, wn, "web.telegram.org"), ip, "/apiws", true, true); l != nil {
			return l, "WebSocket"
		}
	}
	m := "0"
	if media {
		m = "1"
	}
	for _, d := range rt.wk {
		if l := try(d, "", fmt.Sprintf("/apiws?dst=%s&dc=%d&media=%s", tgIPs[dc], dc, m), !rt.cfg.NoTLS, false); l != nil {
			return l, "CF Worker"
		}
	}
	if h2 != nil && h2() {
		return nil, "H2"
	}
	tries := 0
	if rt.cfg.CF {
		doms := rt.cf
		if len(doms) == 0 {
			doms = tgDefaults()
		}
		for _, d := range doms {
			tried := false
			for _, n := range names {
				h := fmt.Sprintf(n, dc, d)
				if rt.cool(h, "") {
					continue // пропуск по кулдауну не тратит лимит из 3 попыток
				}
				tried = true
				if l := try(h, "", "/apiws", !rt.cfg.NoTLS, false); l != nil {
					return l, "CF-прокси"
				}
			}
			if tried {
				if tries++; tries >= 3 { // иначе перебор 20 доменов подвешивает клиента на минуты
					break
				}
			}
		}
	}
	tc, err := net.DialTimeout("tcp", net.JoinHostPort(tgIPs[dc], tgTCPPort), 6*time.Second)
	if err != nil {
		tgFail("DC%d недоступен: %v", dc, err)
		return nil, ""
	}
	if _, err = tc.Write(relay); err != nil {
		tc.Close()
		return nil, ""
	}
	return &tgLinkC{tc: tc}, "TCP"
}

// tgIsErr: пакет DC из одного 4-байтного отрицательного кода (-404, -429...) в обёртке abridged/intermediate.
func tgIsErr(p []byte, t byte) bool {
	if t == 0xef {
		return len(p) == 5 && p[0] == 1 && p[3] == 0xff && p[4] == 0xff
	}
	return len(p) == 8 && p[0] == 4 && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[6] == 0xff && p[7] == 0xff
}

func (rt *tgRT) handle(c net.Conn) {
	h := make([]byte, 64)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, h); err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	tag, idx, ci, ok := tgParse(h, rt.secret)
	if !ok {
		tgFail("клиент с неверным ключом")
		c.SetReadDeadline(time.Now().Add(5 * time.Second)) // как в TG WS: не обрываем сразу, чтобы не выдавать себя
		io.Copy(io.Discard, io.LimitReader(c, 1<<16))
		return
	}
	dc := int(idx)
	if dc < 0 {
		dc = -dc
	}
	if dc >= 10000 { // тестовые DC (10001…) — как в TG WS, приводим к настоящему номеру
		dc %= 10000
	}
	if dc < 1 || dc > 5 && dc != 203 { // 203 — отдельный DC, как в TG WS: в init уходит 203, а не 2
		tgFail("неизвестный DC %d", dc)
		return
	}
	nidx := int16(dc) // в инициализацию для DC уходит нормализованный номер (10002 → 2), как в TG WS
	if idx < 0 {
		nidx = -nidx
	}
	relay := tgRelay(tag, nidx, &ci)
	var h2 func() bool
	if idx < 0 && rt.cfg.CF && !rt.cfg.NoH2 && !rt.cfg.NoTLS {
		h2 = func() bool {
			host := rt.h2Host(dc)
			if host == "" {
				return false
			}
			rt.vlog("DC%d media через H2 %s", dc, host)
			rt.bridgeH2(c, host, tag, &ci)
			return true
		}
	}
	l, via := rt.connect(dc, idx < 0, relay, h2)
	if l == nil {
		return
	}
	defer l.close()
	rt.vlog("DC%d media=%v через %s", dc, idx < 0, via)
	ws, tc := l.ws, l.tc
	size := rt.cfg.Buf * 1024
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		buf, pend := make([]byte, size), []byte{}
		for {
			n, err := c.Read(buf)
			if n > 0 {
				p := make([]byte, n)
				ci.cltDec.XORKeyStream(p, buf[:n])
				if ws != nil {
					var pk [][]byte
					pk, pend = tgSplit(append(pend, p...), tag[0] == 0xef)
					for _, q := range pk {
						e := make([]byte, len(q))
						ci.tgEnc.XORKeyStream(e, q)
						if ws.send(e) != nil {
							return
						}
					}
					pend = append([]byte{}, pend...)
				} else {
					ci.tgEnc.XORKeyStream(p, p)
					if _, e := tc.Write(p); e != nil {
						return
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, size)
		for {
			var p []byte
			if ws != nil {
				var err error
				if p, err = ws.recv(); err != nil {
					return
				}
			} else {
				n, err := tc.Read(buf)
				if n == 0 && err != nil {
					return
				}
				p = append([]byte{}, buf[:n]...)
			}
			ci.tgDec.XORKeyStream(p, p)
			if tgIsErr(p, tag[0]) { // код -404/-429: клиент показал бы «некорректные настройки прокси»
				o := 4
				if tag[0] == 0xef {
					o = 1
				}
				rt.vlog("DC%d вернул ошибку транспорта %d", dc, int32(binary.LittleEndian.Uint32(p[o:])))
				if l.key != "" { // следующие соединения пойдут другим маршрутом (Worker/CF/TCP), а не снова в тот же отказ
					rt.bad.Store(l.key, time.Now().Add(tgCool))
				}
				return
			}
			ci.cltEnc.XORKeyStream(p, p)
			if _, err := c.Write(p); err != nil {
				return
			}
		}
	}()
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
			tgFetchDef()
			d = tgDefaults()
		}
		host, path = "kws2."+d[0], "/apiws"
	}
	w, err := wsDial(host, "", path, !c.NoTLS)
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
