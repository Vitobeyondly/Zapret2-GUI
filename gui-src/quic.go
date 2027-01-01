package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"net"
	"time"
)

var quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func hmacSum(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func expandLabel(secret []byte, label string, n int) []byte {
	l := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(l))}
	info = append(info, l...)
	info = append(info, 0, 1)
	return hmacSum(secret, info)[:n]
}

func quicClientKeys(dcid []byte) (key, iv, hp []byte) {
	s := expandLabel(hmacSum(quicSaltV1, dcid), "client in", 32)
	return expandLabel(s, "quic key", 16), expandLabel(s, "quic iv", 12), expandLabel(s, "quic hp", 16)
}

func varint2(n int) []byte { return []byte{0x40 | byte(n>>8), byte(n)} }

func quicTP(scid []byte) []byte {
	tp := []byte{0x0f, byte(len(scid))}
	tp = append(tp, scid...)
	for _, p := range [][2]byte{{0x04, 0x80}, {0x05, 0x80}, {0x06, 0x80}, {0x07, 0x80}, {0x08, 0x40}, {0x09, 0x40}} {
		tp = append(tp, p[0], 4, p[1], 0x10, 0, 0)
	}
	return tp
}

func quicClientHello(host string, scid []byte) ([]byte, error) {
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: host, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}})
	q.SetTransportParameters(quicTP(scid))
	if err := q.Start(context.Background()); err != nil {
		return nil, err
	}
	var ch []byte
	for {
		ev := q.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			break
		}
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			ch = append(ch, ev.Data...)
		}
	}
	q.Close()
	return ch, nil
}

func quicInitial(dcid, scid, ch []byte) []byte {
	key, iv, hp := quicClientKeys(dcid)
	frame := append([]byte{0x06, 0x00}, varint2(len(ch))...)
	frame = append(frame, ch...)
	hdrLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + 4
	for hdrLen+len(frame)+16 < 1200 {
		frame = append(frame, 0)
	}
	hdr := []byte{0xc3, 0, 0, 0, 1, byte(len(dcid))}
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0)
	hdr = append(hdr, varint2(4+len(frame)+16)...)
	pnOff := len(hdr)
	hdr = append(hdr, 0, 0, 0, 0)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	pkt := gcm.Seal(append([]byte(nil), hdr...), iv, frame, hdr)
	hb, _ := aes.NewCipher(hp)
	mask := make([]byte, 16)
	hb.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

func quicOpen(host string) bool {
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, "443"))
	if err != nil {
		return false
	}
	dcid, scid := make([]byte, 8), make([]byte, 8)
	rand.Read(dcid)
	rand.Read(scid)
	ch, err := quicClientHello(host, scid)
	if err != nil || len(ch) == 0 || len(ch) > 1000 {
		return false
	}
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(quicInitial(dcid, scid, ch)); err != nil {
		return false
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	return err == nil && n > 5 && buf[0]&0x80 != 0 && binary.BigEndian.Uint32(buf[1:5]) <= 1
}
