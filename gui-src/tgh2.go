package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Медиа через HTTP/2: каждый MTProto-пакет — POST https://kws{N}.{домен}/api, все потоки идут по одному соединению.
var (
	tgH2Dial func(ctx context.Context, network, addr string) (net.Conn, error) // тестовый хук
	tgH2TLS  *tls.Config                                                       // тестовый хук
	tgH2Cl   *http.Client
	tgH2Once sync.Once
	tgH2Bad  sync.Map // host -> time.Time до которого не используем
)

func tgH2Client() *http.Client {
	tgH2Once.Do(func() {
		tr := &http.Transport{ForceAttemptHTTP2: true, DisableCompression: true, TLSClientConfig: tgH2TLS, DialContext: tgH2Dial,
			TLSHandshakeTimeout: 8 * time.Second, IdleConnTimeout: 90 * time.Second}
		tgH2Cl = &http.Client{Transport: tr}
	})
	return tgH2Cl
}

func tgH2Probe(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	rq, _ := http.NewRequestWithContext(ctx, "HEAD", "https://"+host+"/api", nil)
	resp, err := tgH2Client().Do(rq)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		return errors.New("нет HTTP/2")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (rt *tgRT) h2Host(dc int) string {
	doms := rt.cf
	if len(doms) == 0 {
		doms = tgDefaults()
	}
	for _, d := range doms {
		h := fmt.Sprintf("kws%d.%s", dc, d)
		if t, ok := tgH2Bad.Load(h); ok && time.Now().Before(t.(time.Time)) {
			continue
		}
		if err := tgH2Probe(h); err != nil {
			rt.vlog("H2 %s: %v", h, err)
			tgH2Bad.Store(h, time.Now().Add(30*time.Second))
			continue
		}
		return h
	}
	return ""
}

// tgPayload снимает транспортную обёртку клиента (и padding) — на сервер уходит чистый MTProto-пакет.
func tgPayload(f []byte, tag []byte) []byte {
	if tag[0] == 0xef {
		if f[0]&0x7f == 0x7f {
			return f[4:]
		}
		return f[1:]
	}
	p := f[4:]
	if tag[0] == 0xdd {
		if len(p) >= 20 && bytes.Equal(p[:8], make([]byte, 8)) {
			if n := 20 + int(binary.LittleEndian.Uint32(p[16:20])); n <= len(p) && len(p)-n <= 15 {
				return p[:n]
			}
		} else if len(p) >= 24 {
			return p[:24+(len(p)-24)/16*16]
		}
	}
	return p
}

func tgFrame(b []byte, tag []byte) []byte {
	if tag[0] == 0xef {
		n := len(b) / 4
		if n < 127 {
			return append([]byte{byte(n)}, b...)
		}
		return append([]byte{0x7f, byte(n), byte(n >> 8), byte(n >> 16)}, b...)
	}
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func tgH2Post(ctx context.Context, host string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	rq, _ := http.NewRequestWithContext(ctx, "POST", "https://"+host+"/api", bytes.NewReader(body))
	rq.Header.Set("Content-Type", "application/octet-stream")
	rq.Header.Set("Accept-Encoding", "identity")
	resp, err := tgH2Client().Do(rq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if len(b) < 4 || len(b)%4 != 0 {
		return nil, errors.New("ответ не выровнен")
	}
	return b, nil
}

func (rt *tgRT) bridgeH2(c net.Conn, host string, tag []byte, ci *tgCiphers) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wmu sync.Mutex
	sem := make(chan struct{}, 16)
	fail := func(err error) {
		rt.vlog("H2 %s: %v", host, err)
		tgH2Bad.Store(host, time.Now().Add(30*time.Second))
		c.Close()
	}
	buf, pend := make([]byte, rt.cfg.Buf*1024), []byte{}
	for {
		n, err := c.Read(buf)
		if n > 0 {
			p := make([]byte, n)
			ci.cltDec.XORKeyStream(p, buf[:n])
			var pk [][]byte
			pk, pend = tgSplit(append(pend, p...), tag[0] == 0xef)
			pend = append([]byte{}, pend...)
			for _, q := range pk {
				body := tgPayload(q, tag)
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				go func() {
					defer func() { <-sem }()
					r, err := tgH2Post(ctx, host, body)
					if err != nil {
						if ctx.Err() == nil {
							fail(err)
						}
						return
					}
					f := tgFrame(r, tag)
					wmu.Lock()
					ci.cltEnc.XORKeyStream(f, f)
					_, err = c.Write(f)
					wmu.Unlock()
					if err != nil {
						c.Close()
					}
				}()
			}
		}
		if err != nil {
			return
		}
	}
}
