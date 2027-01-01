package main

// Медиа через HTTP/2 — порт proxy/cf_h2.py из TG WS: каждый MTProto-пакет — POST https://kws{N}.{домен}/api.
// Ответы, появившиеся на сервере позже, забираются повтором уже отправленного запроса.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	tgH2Dial func(ctx context.Context, network, addr string) (net.Conn, error) // тестовый хук
	tgH2TLS  *tls.Config                                                       // тестовый хук
)

const (
	h2MaxPacket      = 4 << 20
	h2ChanReqs       = 8
	h2ChanBytes      = 8 << 20
	h2LaneReqs       = 64
	h2LaneBytes      = 32 << 20
	h2Cooldown       = 30 * time.Second
	h2ReqTimeout     = 65 * time.Second
	h2SetupTimeout   = 8 * time.Second
	h2ReplayMaxAge   = 30 * time.Second
	h2HistoryBytes   = 64 << 10
	h2HistoryPackets = 16
	h2ChanReplays    = 2
	h2ReplaySlot     = 30 * time.Second
	h2MaxAttempts    = 3
)

var ( // переменные — чтобы тесты не ждали секунды
	h2ReplayIdle    = time.Second
	h2ReplayOverdue = 3 * time.Second
	h2ReplayRetry   = 2 * time.Second
	h2ReplayCheck   = 250 * time.Millisecond
)

type h2Lane struct {
	host            string
	cl              *http.Client
	tr              *http.Transport
	mu              sync.Mutex
	inflight, bytes int
	failedUntil     time.Time
	channels        map[*h2Chan]bool
}

type h2Pool struct {
	rt         *tgRT
	mu         sync.Mutex
	lanes      map[string]*h2Lane
	locks      map[string]*sync.Mutex
	failed     map[string]time.Time
	setupAfter map[int]time.Time
	closed     bool
}

func newH2Pool(rt *tgRT) *h2Pool {
	return &h2Pool{rt: rt, lanes: map[string]*h2Lane{}, locks: map[string]*sync.Mutex{}, failed: map[string]time.Time{}, setupAfter: map[int]time.Time{}}
}

func (p *h2Pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, l := range p.lanes {
		l.mu.Lock()
		for c := range l.channels {
			c.cancel()
		}
		l.mu.Unlock()
		l.tr.CloseIdleConnections()
	}
}

func newH2Lane(host string) *h2Lane {
	var cfg *tls.Config
	if tgH2TLS != nil {
		cfg = tgH2TLS.Clone()
	}
	tr := &http.Transport{ForceAttemptHTTP2: true, DisableCompression: true, TLSClientConfig: cfg, DialContext: tgH2Dial,
		TLSHandshakeTimeout: 8 * time.Second, IdleConnTimeout: 90 * time.Second}
	return &h2Lane{host: host, tr: tr, cl: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, channels: map[*h2Chan]bool{}}
}

func (l *h2Lane) preflight(ctx context.Context) error {
	rq, _ := http.NewRequestWithContext(ctx, "HEAD", "https://"+l.host+"/api", nil)
	resp, err := l.cl.Do(rq)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		return errors.New("нет HTTP/2")
	}
	if s := resp.StatusCode; !(s >= 200 && s < 300 || s == 405 || s == 501) {
		return fmt.Errorf("HTTP %d", s)
	}
	return nil
}

// open: nil — H2 недоступен, идём обычным CF-WS
func (p *h2Pool) open(dc int) *h2Chan {
	p.mu.Lock()
	skip := p.closed || time.Now().Before(p.setupAfter[dc]) || tgIPs[dc] == ""
	p.mu.Unlock()
	if skip {
		return nil
	}
	ctx, cancel := context.WithTimeout(p.rt.ctx, h2SetupTimeout)
	defer cancel()
	for _, base := range p.rt.cfDomains(dc) {
		if ctx.Err() != nil {
			break
		}
		if p.rt.tlsCooling(base) {
			continue
		}
		if l := p.lane(ctx, fmt.Sprintf("kws%d.%s", dc, base)); l != nil {
			p.rt.keepDomain(dc, base)
			return newH2Chan(l)
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		p.mu.Lock()
		p.setupAfter[dc] = time.Now().Add(h2Cooldown)
		p.mu.Unlock()
	}
	return nil
}

func (p *h2Pool) lane(ctx context.Context, host string) *h2Lane {
	p.mu.Lock()
	lk := p.locks[host]
	if lk == nil {
		lk = &sync.Mutex{}
		p.locks[host] = lk
	}
	p.mu.Unlock()
	lk.Lock()
	defer lk.Unlock()
	p.mu.Lock()
	l, until := p.lanes[host], p.failed[host]
	p.mu.Unlock()
	if l != nil {
		l.mu.Lock()
		if l.failedUntil.After(until) {
			until = l.failedUntil
		}
		l.mu.Unlock()
	}
	if time.Now().Before(until) {
		return nil
	}
	if l != nil {
		return l
	}
	l = newH2Lane(host)
	err := l.preflight(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.rt.vlog("H2 %s: %v", host, err)
		if ctx.Err() == nil {
			p.failed[host] = time.Now().Add(h2Cooldown)
		}
	}
	if err != nil || p.closed {
		l.tr.CloseIdleConnections()
		return nil
	}
	p.lanes[host] = l
	return l
}

type h2Req struct {
	body      []byte
	replay    bool
	cancel    context.CancelFunc
	sent      time.Time // тело ушло; обнуляется, когда слот отобран
	receiving bool
	packet    *h2Packet
}

type h2Packet struct {
	sentAt, lastTry time.Time
	body            []byte
	seq, attempts   int
	pending         *h2Req
	originals       map[*h2Req]bool
	retired         bool
	replyID         []byte
}

type h2Chan struct {
	lane   *h2Lane
	ctx    context.Context
	cancel context.CancelFunc
	queue  chan []byte

	mu                     sync.Mutex
	change                 chan struct{} // закрывается при любом освобождении места
	pending                map[*h2Req]bool
	pendingBytes, requests int
	replyBytes             int
	history                []*h2Packet
	key                    string
	lastProgress           time.Time
	delivering             bool
	transport              int32 // код ошибки транспорта для клиента

	sendMu sync.Mutex
}

func newH2Chan(l *h2Lane) *h2Chan {
	c := &h2Chan{lane: l, queue: make(chan []byte, 16), change: make(chan struct{}), pending: map[*h2Req]bool{}, lastProgress: time.Now()}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	l.mu.Lock()
	l.channels[c] = true
	l.mu.Unlock()
	return c
}

func (c *h2Chan) close() {
	c.cancel()
	c.lane.mu.Lock()
	delete(c.lane.channels, c)
	c.lane.mu.Unlock()
}

func (c *h2Chan) fail(err error) {
	var te h2Transport
	c.mu.Lock()
	if c.ctx.Err() == nil && errors.As(err, &te) {
		c.transport = int32(te)
	}
	c.mu.Unlock()
	c.cancel()
}

type h2Transport int32

func (e h2Transport) Error() string {
	return fmt.Sprintf("ошибка транспорта %d", int32(e))
}

func (c *h2Chan) capacityLocked(n int) bool {
	return len(c.pending) < h2ChanReqs && c.pendingBytes+n <= h2ChanBytes
}

func (l *h2Lane) reserve(n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inflight >= h2LaneReqs || l.bytes+n > h2LaneBytes {
		return false
	}
	l.inflight++
	l.bytes += n
	return true
}

func (l *h2Lane) release(n int) {
	l.mu.Lock()
	l.inflight--
	l.bytes -= n
	l.mu.Unlock()
}

// send — новый пакет клиента; ждёт места, при необходимости отбирая слот у зависших запросов
func (c *h2Chan) send(body []byte) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	deadline := time.Now().Add(h2ReqTimeout)
	for {
		c.mu.Lock()
		if c.capacityLocked(len(body)) && c.lane.reserve(len(body)) {
			c.startLocked(body, nil)
			c.mu.Unlock()
			return nil
		}
		ch := c.change
		c.mu.Unlock()
		if time.Now().After(deadline) {
			return errors.New("H2: нет свободного слота")
		}
		c.makeRoom(len(body))
		select {
		case <-c.ctx.Done():
			return c.ctx.Err()
		case <-ch:
		case <-time.After(h2ReplayCheck):
		}
	}
}

// makeRoom отменяет один запрос, давно отправленный и не отвечающий (_make_upload_room)
func (c *h2Chan) makeRoom(n int) {
	c.mu.Lock()
	chans := []*h2Chan{c}
	full := !c.capacityLocked(n)
	c.mu.Unlock()
	if !full {
		c.lane.mu.Lock()
		chans = chans[:0]
		for x := range c.lane.channels {
			chans = append(chans, x)
		}
		c.lane.mu.Unlock()
	}
	for _, x := range chans {
		x.mu.Lock()
		var victim *h2Req
		for r := range x.pending {
			if r.sent.IsZero() || r.receiving || time.Since(r.sent) < h2ReplayOverdue {
				continue
			}
			if !r.replay && (r.packet == nil || time.Since(r.packet.sentAt) > h2ReplayMaxAge) {
				continue
			}
			if victim == nil || r.replay && !victim.replay || r.replay == victim.replay && r.sent.Before(victim.sent) {
				victim = r
			}
		}
		if victim != nil {
			victim.sent = time.Time{}
			if !victim.replay {
				victim.packet.retired = true
			}
			victim.cancel()
		}
		x.mu.Unlock()
		if victim != nil {
			return
		}
	}
}

func (c *h2Chan) findLocked(body []byte) *h2Packet {
	for _, p := range c.history {
		if bytes.Equal(p.body, body) {
			return p
		}
	}
	return nil
}

// rememberLocked: незашифрованные пакеты (auth_key_id = 0) не повторяем
func (c *h2Chan) rememberLocked(body []byte, now time.Time) *h2Packet {
	if len(body) < 8 || bytes.Equal(body[:8], make([]byte, 8)) {
		return nil
	}
	if k := string(body[:8]); k != c.key {
		c.history, c.key = nil, k
	}
	if len(body) > h2HistoryBytes {
		return nil
	}
	p := c.findLocked(body)
	if p == nil {
		p = &h2Packet{sentAt: now, body: body, seq: c.requests, originals: map[*h2Req]bool{}}
		c.history = append(c.history, p)
	}
	return p
}

func (c *h2Chan) trimLocked(now time.Time) {
	total := 0
	for _, p := range c.history {
		total += len(p.body)
	}
	for len(c.history) > h2HistoryPackets || total > h2HistoryBytes {
		i := slices.IndexFunc(c.history, func(p *h2Packet) bool {
			return len(p.originals) == 0 && !(p.retired && p.attempts < h2MaxAttempts && now.Sub(p.sentAt) <= h2ReplayMaxAge)
		})
		i = max(i, 0)
		total -= len(c.history[i].body)
		c.history = slices.Delete(c.history, i, i+1)
	}
}

// startLocked: место в lane уже занято; replayOf != nil — повтор
func (c *h2Chan) startLocked(body []byte, replayOf *h2Packet) {
	now := time.Now()
	ctx, cancel := context.WithTimeout(c.ctx, h2ReqTimeout)
	r := &h2Req{body: body, cancel: cancel}
	c.requests++
	c.pending[r] = true
	c.pendingBytes += len(body)
	if replayOf == nil {
		if p := c.rememberLocked(body, now); p != nil {
			r.packet = p
			p.originals[r] = true
			c.trimLocked(now)
		}
	} else {
		r.replay, r.packet = true, replayOf
		replayOf.attempts++
		replayOf.lastTry = now
		replayOf.pending = r
	}
	go c.run(ctx, r)
}

func (c *h2Chan) run(ctx context.Context, r *h2Req) {
	defer r.cancel()
	reply, err := c.post(ctx, r)
	cancelled := errors.Is(ctx.Err(), context.Canceled)
	c.mu.Lock()
	if err == nil {
		c.lastProgress = time.Now()
		if len(reply) > 0 && c.ctx.Err() == nil {
			if p := r.packet; p != nil {
				id := reply[:min(24, len(reply))]
				if !bytes.Equal(id, p.replyID) {
					p.replyID, p.attempts = append([]byte{}, id...), 0
				}
			}
			full := c.replyBytes+len(reply) > h2ChanBytes
			if !full {
				select {
				case c.queue <- reply:
					c.replyBytes += len(reply)
				default:
					full = true
				}
			}
			if full {
				err = errors.New("H2: очередь ответов переполнена")
			}
		}
	}
	delete(c.pending, r)
	c.pendingBytes -= len(r.body)
	if p := r.packet; p != nil {
		delete(p.originals, r)
		if p.pending == r {
			p.pending = nil
		}
	}
	close(c.change)
	c.change = make(chan struct{})
	c.mu.Unlock()
	c.lane.release(len(r.body))
	if err != nil && !cancelled {
		c.fail(err)
	}
}

func (c *h2Chan) post(ctx context.Context, r *h2Req) ([]byte, error) {
	tctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) {
		c.mu.Lock()
		r.sent = time.Now()
		c.mu.Unlock()
	}})
	rq, _ := http.NewRequestWithContext(tctx, "POST", "https://"+c.lane.host+"/api", bytes.NewReader(r.body))
	rq.Header.Set("Content-Type", "application/octet-stream")
	rq.Header.Set("Accept-Encoding", "identity")
	broken := func(e error) ([]byte, error) { // домен отставляем на 30 секунд
		if !errors.Is(ctx.Err(), context.Canceled) {
			c.lane.mu.Lock()
			c.lane.failedUntil = time.Now().Add(h2Cooldown)
			c.lane.mu.Unlock()
		}
		return nil, e
	}
	resp, err := c.lane.cl.Do(rq)
	if err != nil {
		return broken(err)
	}
	defer resp.Body.Close()
	switch s := resp.StatusCode; {
	case s == 403 || s == 404 || s == 429 || s == 444:
		return nil, h2Transport(-s)
	case resp.ProtoMajor != 2:
		return broken(errors.New("нет HTTP/2"))
	case s != 200:
		return broken(fmt.Errorf("HTTP %d", s))
	case strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html"):
		return broken(errors.New("HTML вместо MTProto"))
	}
	c.mu.Lock()
	r.receiving, c.lastProgress = true, time.Now()
	c.mu.Unlock()
	b, err := io.ReadAll(io.LimitReader(resp.Body, h2MaxPacket+1))
	if err != nil {
		return broken(err)
	}
	if len(b) > h2MaxPacket || len(b)%4 != 0 {
		return broken(errors.New("ответ неверной длины"))
	}
	if len(b) == 4 {
		if code := int32(binary.LittleEndian.Uint32(b)); code < 0 {
			return nil, h2Transport(code)
		}
	}
	return b, nil
}

func (c *h2Chan) overdueLocked(p *h2Packet, now time.Time) bool {
	if p.retired {
		return true
	}
	for r := range p.originals {
		if !r.sent.IsZero() && !r.receiving && now.Sub(r.sent) >= h2ReplayOverdue {
			return true
		}
	}
	return false
}

// dueLocked — _replay_blocker без диагностики
func (c *h2Chan) dueLocked(p *h2Packet, now time.Time) bool {
	last := p == c.history[len(c.history)-1]
	limit := 0
	if len(p.originals) > 0 || p.retired || last {
		limit = h2MaxAttempts
	}
	if now.Sub(p.sentAt) > h2ReplayMaxAge || p.attempts >= limit || c.replyBytes > 0 || c.delivering {
		return false
	}
	for r := range p.originals {
		if r.receiving {
			return false
		}
	}
	replayed := !p.lastTry.IsZero()
	if p.pending != nil && p.pending.receiving || replayed && now.Sub(p.lastTry) < h2ReplayRetry {
		return false
	}
	if c.overdueLocked(p, now) {
		return true
	}
	if !last {
		return false
	}
	for r := range c.pending {
		if r != p.pending {
			return false
		}
	}
	return !replayed || now.Sub(c.lastProgress) >= h2ReplayIdle
}

func (c *h2Chan) recoverOnce(now time.Time) {
	if !c.sendMu.TryLock() {
		return
	}
	defer c.sendMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.replyBytes > 0 || c.delivering {
		return
	}
	cand := slices.Clone(c.history)
	slices.SortStableFunc(cand, func(a, b *h2Packet) int {
		x, y := c.overdueLocked(a, now), c.overdueLocked(b, now)
		switch {
		case x != y:
			if x {
				return -1
			}
			return 1
		case x:
			return a.seq - b.seq
		}
		return b.seq - a.seq
	})
	for _, p := range cand {
		if !c.dueLocked(p, now) {
			continue
		}
		old := p.pending
		if old == nil {
			n := 0
			var free *h2Req
			for r := range c.pending {
				if r.replay {
					n++
					if !r.receiving {
						free = r
					}
				}
			}
			if n >= h2ChanReplays {
				if free == nil {
					continue
				}
				old = free
			}
		}
		if old != nil {
			if old.receiving || old.sent.IsZero() || now.Sub(old.sent) < h2ReplaySlot {
				continue
			}
			old.cancel() // слот освободится, повтор уйдёт на следующем тике
			return
		}
		if c.capacityLocked(len(p.body)) && c.lane.reserve(len(p.body)) {
			c.startLocked(p.body, p)
		}
		return
	}
}

// h2ReadPacket снимает транспортную обёртку клиента и padding (_read_packet)
func h2ReadPacket(r io.Reader, tag byte) ([]byte, error) {
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	var length int
	if tag == 0xef {
		b, err := read(1)
		if err != nil {
			return nil, err
		}
		words := int(b[0] & 0x7f)
		if words == 0x7f {
			if b, err = read(3); err != nil {
				return nil, err
			}
			words = int(b[0]) | int(b[1])<<8 | int(b[2])<<16
		}
		length = words * 4
	} else {
		b, err := read(4)
		if err != nil {
			return nil, err
		}
		length = int(binary.LittleEndian.Uint32(b) & 0x7fffffff)
	}
	limit := h2MaxPacket
	if tag == 0xdd {
		limit += 256
	}
	if length < 24 || length > limit {
		return nil, fmt.Errorf("длина пакета вне диапазона: %d", length)
	}
	body, err := read(length)
	if err != nil {
		return nil, err
	}
	if tag == 0xdd {
		n, maxPad := 24+(length-24)/16*16, 15
		if bytes.Equal(body[:8], make([]byte, 8)) {
			n, maxPad = 20+int(binary.LittleEndian.Uint32(body[16:20])), 256
		}
		if n < 24 || n > length || length-n > maxPad {
			return nil, errors.New("неверный padding")
		}
		body = body[:n]
	}
	if len(body)%4 != 0 || len(body) > h2MaxPacket {
		return nil, errors.New("неверное выравнивание пакета")
	}
	return body, nil
}

func tgFrame(b []byte, tag byte) []byte {
	if tag == 0xef {
		n := len(b) / 4
		if n < 127 {
			return append([]byte{byte(n)}, b...)
		}
		return append([]byte{0x7f, byte(n), byte(n >> 8), byte(n >> 16)}, b...)
	}
	var pad []byte
	if tag == 0xdd {
		var r [4]byte
		rand.Read(r[:])
		pad = r[1 : 1+r[0]%4]
	}
	return append(append(binary.LittleEndian.AppendUint32(nil, uint32(len(b)+len(pad))), b...), pad...)
}

type decReader struct {
	r  io.Reader
	ci *tgCiphers
}

func (d decReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.ci.cltDec.XORKeyStream(p[:n], p[:n])
	return n, err
}

func bridgeH2(conn net.Conn, c *h2Chan, ci *tgCiphers, tag []byte) {
	defer c.close()
	write := func(b []byte) error {
		f := tgFrame(b, tag[0])
		ci.cltEnc.XORKeyStream(f, f)
		_, err := conn.Write(f)
		return err
	}
	up := make(chan struct{})
	go func() {
		defer close(up)
		defer c.cancel()
		in := decReader{conn, ci}
		for {
			body, err := h2ReadPacket(in, tag[0])
			if err != nil || c.send(body) != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(h2ReplayCheck)
	defer tick.Stop()
loop:
	for {
		select {
		case <-c.ctx.Done():
			break loop
		case now := <-tick.C:
			c.recoverOnce(now)
		case b := <-c.queue:
			c.mu.Lock()
			c.delivering = true
			c.replyBytes -= len(b)
			c.mu.Unlock()
			err := write(b)
			c.mu.Lock()
			c.delivering, c.lastProgress = false, time.Now()
			c.mu.Unlock()
			if err != nil {
				break loop
			}
		}
	}
	c.mu.Lock()
	code := c.transport
	c.mu.Unlock()
	if code != 0 { // клиент должен получить код ошибки, а не просто обрыв
		write(binary.LittleEndian.AppendUint32(nil, uint32(code)))
	}
	conn.Close()
	<-up
}
