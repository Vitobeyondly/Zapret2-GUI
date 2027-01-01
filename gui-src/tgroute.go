package main

// Маршруты, пулы и домены — порт proxy/{pool,balancer,cf_websocket,raw_websocket,bridge,config}.py из TG WS.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var tgTestIPs = map[int]string{1: "149.154.175.10", 2: "149.154.167.40", 3: "149.154.175.117"}

// тестовые хуки
var (
	wsPort443, wsPort80 = "443", "80"
	wsTLSBase           *tls.Config
)

type tgWsErr struct{ code int }

func (e tgWsErr) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// wsDial: sni != "" — фронтинг (цепочка сертификата проверяется, имя нет), как в TG WS
func wsDial(host, ip, path, sni string, useTLS bool, timeout time.Duration) (*wsConn, error) {
	addr, port := host, wsPort443
	if ip != "" {
		addr = ip
	}
	if !useTLS {
		port = wsPort80
	}
	deadline := time.Now().Add(timeout)
	raw, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", net.JoinHostPort(addr, port))
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(deadline)
	var t net.Conn = raw
	if useTLS {
		cfg := &tls.Config{}
		if wsTLSBase != nil {
			cfg = wsTLSBase.Clone()
		}
		cfg.ServerName = host
		if sni != "" {
			roots := cfg.RootCAs
			cfg.ServerName, cfg.InsecureSkipVerify = sni, true
			cfg.VerifyConnection = func(cs tls.ConnectionState) error {
				o := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
				for _, c := range cs.PeerCertificates[1:] {
					o.Intermediates.AddCert(c)
				}
				_, err := cs.PeerCertificates[0].Verify(o)
				return err
			}
		}
		tc := tls.Client(raw, cfg)
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		t = tc
	}
	k := make([]byte, 16)
	rand.Read(k)
	if _, err := fmt.Fprintf(t, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n", path, host, base64.StdEncoding.EncodeToString(k)); err != nil {
		raw.Close()
		return nil, err
	}
	br := bufio.NewReader(t)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if resp.StatusCode != 101 {
		raw.Close()
		return nil, tgWsErr{resp.StatusCode}
	}
	raw.SetDeadline(time.Time{})
	return &wsConn{c: t, r: br, at: time.Now()}, nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type tgKey struct {
	dc          int
	media, test bool
	worker      bool
}

type tgBucket struct {
	items             []*wsConn
	filling, rotating bool
	fails             int
	after             time.Time
}

type tgRT struct {
	cfg    tgCfg
	secret []byte
	dcs    map[int]string
	cf, wk []string

	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	pool      map[tgKey]*tgBucket
	fronting  bool
	wkSecure  bool
	exhausted map[string]time.Time // Worker-домен -> до какого времени не трогаем

	// balancer
	domains []string
	dcDom   map[int]string
	// cf_websocket
	cfUntil        map[cfKey]time.Time
	cfTLS, cfPlain int
	// backoff TCP
	tcpFails      map[string]int
	tcpAfter      map[string]time.Time
	tcpConnecting map[string]bool

	h2      *h2Pool
	appdata int // длина первой записи сайта маскировки (Fake TLS)
}

func newTgRT(cfg tgCfg, secret []byte) *tgRT {
	rt := &tgRT{cfg: cfg, secret: secret, pool: map[tgKey]*tgBucket{}, wkSecure: true, exhausted: map[string]time.Time{},
		cfUntil: map[cfKey]time.Time{}, tcpFails: map[string]int{}, tcpAfter: map[string]time.Time{}, tcpConnecting: map[string]bool{}}
	rt.dcs, _ = tgDCMap(cfg.DC)
	rt.cf, _ = tgDomains(cfg.CFDom)
	rt.wk, _ = tgDomains(cfg.Wk)
	rt.ctx, rt.cancel = context.WithCancel(context.Background())
	if len(rt.cf) > 0 {
		rt.setDomains(rt.cf)
	} else {
		rt.setDomains(tgDecode(tgEnc))
	}
	rt.h2 = newH2Pool(rt)
	return rt
}

// start: обновление доменов раз в час, прогрев пулов, замер сайта маскировки
func (rt *tgRT) start() {
	if len(rt.cf) == 0 && rt.cfg.CF {
		go func() {
			for {
				if d := tgFetchDef(); len(d) > 0 {
					rt.setDomains(d)
				}
				select {
				case <-rt.ctx.Done():
					return
				case <-time.After(time.Hour):
				}
			}
		}()
	}
	if rt.cfg.FTLS != "" {
		go func() {
			n := fakeProbe(rt.cfg.FTLS, "443")
			rt.mu.Lock()
			rt.appdata = n
			rt.mu.Unlock()
		}()
	}
	for dc := range rt.dcs {
		for _, media := range []bool{false, true} {
			rt.refill(tgKey{dc: dc, media: media})
		}
	}
	for dc := range tgIPs {
		if _, ok := rt.dcs[dc]; !ok && len(rt.wk) > 0 {
			rt.refill(tgKey{dc: dc, worker: true})
		}
	}
}

func (rt *tgRT) close() {
	rt.cancel()
	rt.mu.Lock()
	for _, b := range rt.pool {
		for _, w := range b.items {
			w.c.Close()
		}
		b.items = nil
	}
	rt.mu.Unlock()
	rt.h2.close()
}

func (rt *tgRT) vlog(f string, a ...any) {
	if rt.cfg.Verbose {
		logf("TG: "+f, a...)
	}
}

func (rt *tgRT) sockOpts(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok && rt.cfg.Buf > 0 {
		t.SetReadBuffer(rt.cfg.Buf * 1024)
		t.SetWriteBuffer(rt.cfg.Buf * 1024)
	}
}

// ---- пулы ----

func wsDomains(dc int, media bool) []string {
	if dc == 203 {
		dc = 2
	}
	d := fmt.Sprintf("kws%d.web.telegram.org", dc)
	if !media {
		return []string{d}
	}
	return []string{fmt.Sprintf("kws%d-1.web.telegram.org", dc), d}
}

func (k tgKey) maxAge() time.Duration {
	if k.worker {
		return 100 * time.Second
	}
	return 120 * time.Second
}

func (rt *tgRT) poolSize(k tgKey) int {
	if k.worker {
		return min(rt.cfg.Pool, 1)
	}
	return rt.cfg.Pool
}

func (rt *tgRT) bucket(k tgKey) *tgBucket {
	b := rt.pool[k]
	if b == nil {
		b = &tgBucket{}
		rt.pool[k] = b
	}
	return b
}

// take отдаёт готовое соединение из пула (nil — нет) и заказывает пополнение; сам никогда не ждёт дозвона
func (rt *tgRT) take(k tgKey) *wsConn {
	if rt.cfg.Pool <= 0 {
		return nil
	}
	var got *wsConn
	rt.mu.Lock()
	b := rt.bucket(k)
	for len(b.items) > 0 && got == nil {
		w := b.items[0]
		b.items = b.items[1:]
		if time.Since(w.at) < k.maxAge() && w.alive() {
			got = w
		} else {
			w.c.Close()
		}
	}
	rt.mu.Unlock()
	rt.refill(k)
	return got
}

func (rt *tgRT) wsGet(dc int, media, test bool) *wsConn {
	if rt.dcs[dc] == "" {
		return nil
	}
	return rt.take(tgKey{dc: dc, media: media, test: test})
}

func (rt *tgRT) refill(k tgKey) {
	if rt.cfg.Pool <= 0 || rt.ctx.Err() != nil {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	b := rt.bucket(k)
	if !b.rotating {
		b.rotating = true
		go rt.rotate(k)
	}
	need := rt.poolSize(k) - len(b.items)
	if b.filling || need <= 0 || time.Now().Before(b.after) {
		return
	}
	b.filling = true
	go func() {
		var wg sync.WaitGroup
		n := 0
		for i := 0; i < need; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w := rt.connectOne(k)
				if w == nil {
					return
				}
				rt.mu.Lock()
				defer rt.mu.Unlock()
				if rt.ctx.Err() != nil {
					w.c.Close()
					return
				}
				b.items = append(b.items, w)
				n++
			}()
		}
		wg.Wait()
		rt.mu.Lock()
		defer rt.mu.Unlock()
		b.filling = false
		if n > 0 {
			b.fails, b.after = 0, time.Time{}
			return
		}
		b.fails++
		delay := min(time.Second<<min(b.fails-1, 12), time.Hour)
		b.after = time.Now().Add(delay)
		rt.vlog("пул DC%d media=%v: не удалось, повтор через %v", k.dc, k.media, delay)
	}()
}

func (rt *tgRT) rotate(k tgKey) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-rt.ctx.Done():
			return
		case <-t.C:
		}
		rt.mu.Lock()
		b := rt.bucket(k)
		live := b.items[:0]
		for _, w := range b.items {
			if time.Since(w.at) < k.maxAge() && w.alive() {
				live = append(live, w)
			} else {
				w.c.Close()
			}
		}
		b.items = live
		rt.mu.Unlock()
		rt.refill(k)
	}
}

func (rt *tgRT) connectOne(k tgKey) *wsConn {
	if k.worker {
		return rt.workerDial(k.dc, tgIPs[k.dc], 8*time.Second)
	}
	path := "/apiws"
	if k.test {
		path += "_test"
	}
	for _, d := range wsDomains(k.dc, k.media) {
		rt.mu.Lock()
		first := rt.fronting
		rt.mu.Unlock()
		for _, fronted := range []bool{first, !first} {
			sni, timeout := "", 8*time.Second
			if fronted {
				sni, timeout = "sprinthost.ru", 7*time.Second
			}
			w, err := wsDial(d, rt.dcs[k.dc], path, sni, true, timeout)
			if err != nil {
				rt.vlog("%s (фронтинг=%v): %v", d, fronted, err)
				tgFail("%s: %v", d, err)
				continue
			}
			rt.mu.Lock()
			rt.fronting = fronted
			rt.mu.Unlock()
			return w
		}
	}
	return nil
}

// ---- CF Worker ----

func (rt *tgRT) workerDial(dc int, dst string, timeout time.Duration) *wsConn {
	rt.mu.Lock()
	secure := rt.wkSecure
	var doms []string
	for _, d := range rt.wk {
		if time.Now().After(rt.exhausted[d]) {
			doms = append(doms, d)
		}
	}
	rt.mu.Unlock()
	mrand.Shuffle(len(doms), func(i, j int) { doms[i], doms[j] = doms[j], doms[i] })
	modes := []bool{secure, !secure}
	if rt.cfg.NoTLS {
		modes = []bool{false}
	}
	path := "/apiws?" + url.Values{"dst": {dst}, "dc": {fmt.Sprint(dc)}}.Encode()
	for _, d := range doms {
		for i, s := range modes {
			w, err := wsDial(d, "", path, "", s, timeout)
			if err != nil {
				rt.vlog("Worker %s DC%d (tls=%v): %v", d, dc, s, err)
				if i+1 < len(modes) && isTimeout(err) {
					continue
				}
				rt.workerFail(d, err)
				break
			}
			rt.mu.Lock()
			rt.wkSecure = s
			rt.mu.Unlock()
			return w
		}
	}
	return nil
}

func (rt *tgRT) workerFail(d string, err error) {
	var he tgWsErr
	until := time.Now().Add(time.Minute)
	if errors.As(err, &he) {
		switch {
		case he.code == 429: // дневной лимит бесплатного тарифа — до полуночи UTC
			until = time.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
		case he.code < 500:
			return
		}
	}
	rt.mu.Lock()
	rt.exhausted[d] = until
	rt.mu.Unlock()
}

// ---- CF-прокси ----

func (rt *tgRT) setDomains(d []string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(d) == 0 || strings.Join(d, ",") == strings.Join(rt.domains, ",") {
		return
	}
	rt.domains = append([]string{}, d...)
	rt.dcDom = map[int]string{}
	for _, dc := range []int{1, 2, 3, 4, 5, 203} {
		rt.dcDom[dc] = d[mrand.Intn(len(d))]
	}
}

// cfDomains: закреплённый за DC домен первым, остальные вперемешку
func (rt *tgRT) cfDomains(dc int) []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	cur, out := rt.dcDom[dc], []string{}
	if cur != "" {
		out = append(out, cur)
	}
	for _, i := range mrand.Perm(len(rt.domains)) {
		if rt.domains[i] != cur {
			out = append(out, rt.domains[i])
		}
	}
	return out
}

func (rt *tgRT) keepDomain(dc int, d string) {
	rt.mu.Lock()
	rt.dcDom[dc] = d
	rt.mu.Unlock()
}

type cfKey struct {
	name string
	tls  bool
}

var cfTimeouts = []time.Duration{3 * time.Second, 3 * time.Second, 5 * time.Second, 5 * time.Second, 10 * time.Second}

const cfCooldown = 30 * time.Second

func (rt *tgRT) prefersTLS() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.cfTLS >= rt.cfPlain
}

func (rt *tgRT) tlsCooling(name string) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return time.Now().Before(rt.cfUntil[cfKey{name, true}])
}

// cfConnect — connect_cf_domains: после таймаута следующая попытка с другим режимом TLS/без TLS
func (rt *tgRT) cfConnect(dc int) (*wsConn, string) {
	names := rt.cfDomains(dc)
	secure := !rt.cfg.NoTLS
	single := secure && len(names) == 1
	if single {
		names = append(names, names[0])
	}
	timeouts, tlsFirst := 0, rt.prefersTLS()
	for i, name := range names {
		if rt.ctx.Err() != nil {
			break
		}
		useTLS := secure && tlsFirst != (timeouts%2 == 1)
		if single && i == 1 && timeouts == 0 {
			useTLS = !tlsFirst
		}
		key := cfKey{name, useTLS}
		rt.mu.Lock()
		until, had := rt.cfUntil[key]
		if had && time.Now().Before(until) {
			rt.mu.Unlock()
			continue
		}
		if had { // пока пробуем, другие этот вариант не трогают
			rt.cfUntil[key] = time.Now().Add(time.Hour)
		}
		rt.mu.Unlock()
		host := fmt.Sprintf("kws%d.%s", dc, name)
		w, err := wsDial(host, "", "/apiws", "", useTLS, cfTimeouts[timeouts])
		rt.mu.Lock()
		if err != nil && isTimeout(err) {
			rt.cfUntil[key] = time.Now().Add(cfCooldown)
			rt.mu.Unlock()
			rt.vlog("CF %s (tls=%v): таймаут", host, useTLS)
			if timeouts++; timeouts >= len(cfTimeouts) {
				break
			}
			continue
		}
		delete(rt.cfUntil, key)
		if err == nil {
			if useTLS {
				rt.cfTLS++
			} else {
				rt.cfPlain++
			}
			rt.mu.Unlock()
			return w, name
		}
		rt.mu.Unlock()
		rt.vlog("CF %s (tls=%v): %v", host, useTLS, err)
		tgFail("%s: %v", host, err)
		if single {
			break
		}
	}
	return nil, ""
}

// ---- запасные маршруты (do_fallback) ----

func (rt *tgRT) fallback(c net.Conn, relay, tag []byte, dc int, media, test bool, ci *tgCiphers) {
	dst := tgIPs[dc]
	if test {
		dst = tgTestIPs[dc]
	}
	if len(rt.wk) > 0 && dst != "" {
		var w *wsConn
		if !test {
			w = rt.take(tgKey{dc: dc, worker: true})
		}
		if w == nil {
			w = rt.workerDial(dc, dst, 10*time.Second)
		}
		if w != nil {
			rt.vlog("DC%d media=%v через CF Worker", dc, media)
			if w.send(relay) == nil {
				rt.bridgeWS(c, w, tag, dc, ci, false)
			} else {
				w.c.Close()
			}
			return
		}
	}
	if rt.cfg.CF && !test {
		if media && !rt.cfg.NoH2 && !rt.cfg.NoTLS && rt.prefersTLS() {
			if ch := rt.h2.open(dc); ch != nil {
				rt.vlog("DC%d media через H2 %s", dc, ch.lane.host)
				bridgeH2(c, ch, ci, tag)
				return
			}
		}
		if w, dom := rt.cfConnect(dc); w != nil {
			rt.keepDomain(dc, dom)
			rt.vlog("DC%d media=%v через CF-прокси", dc, media)
			if w.send(relay) == nil {
				rt.bridgeWS(c, w, tag, dc, ci, true)
			} else {
				w.c.Close()
			}
			return
		}
	}
	if dst != "" {
		if s := rt.tcpDial(dst, relay); s != nil {
			rt.vlog("DC%d media=%v через TCP", dc, media)
			bridgeTCP(c, s, ci)
			return
		}
	}
	tgFail("DC%d: нет доступного маршрута", dc)
}

func (rt *tgRT) tcpDial(dst string, relay []byte) net.Conn {
	rt.mu.Lock()
	if rt.tcpConnecting[dst] || time.Now().Before(rt.tcpAfter[dst]) {
		rt.mu.Unlock()
		return nil
	}
	rt.tcpConnecting[dst] = true
	rt.mu.Unlock()
	s, err := net.DialTimeout("tcp", net.JoinHostPort(dst, tgTCPPort), 10*time.Second)
	if err == nil {
		rt.sockOpts(s)
		if _, err = s.Write(relay); err != nil {
			s.Close()
		}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.tcpConnecting, dst)
	if err != nil {
		rt.tcpFails[dst]++
		rt.tcpAfter[dst] = time.Now().Add(min(30*time.Second<<min(rt.tcpFails[dst]-1, 7), time.Hour))
		tgFail("TCP %s: %v", dst, err)
		return nil
	}
	delete(rt.tcpFails, dst)
	delete(rt.tcpAfter, dst)
	return s
}

// ---- список доменов с GitHub ----

const tgDomURL = "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"

// tgFetchDef: nil, если список не получен или в нём меньше трёх годных доменов
func tgFetchDef() []string {
	// сначала по закреплённому IP (обход блокировки DNS), затем обычным путём
	pinned := &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, "185.199.109.133:443")
	}}
	defer pinned.CloseIdleConnections()
	sfx := make([]byte, 4)
	rand.Read(sfx)
	for _, tr := range []http.RoundTripper{pinned, http.DefaultTransport} {
		rq, _ := http.NewRequest("GET", fmt.Sprintf("%s?%x", tgDomURL, sfx), nil)
		rq.Header.Set("User-Agent", "tg-ws-proxy")
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(rq)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if resp.StatusCode == 200 {
			return tgParseList(string(b))
		}
	}
	return nil
}

func tgParseList(s string) []string {
	var l []string
	for _, x := range strings.Split(s, "\n") {
		if x = strings.TrimSpace(x); x != "" && !strings.HasPrefix(x, "#") {
			l = append(l, x)
		}
	}
	seen, out := map[string]bool{}, []string{}
	for _, d := range tgDecode(l) {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) < 3 {
		return nil
	}
	return out
}
