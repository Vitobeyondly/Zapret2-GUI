package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
)

func TestTgCrypto(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 16)
	init := make([]byte, 64)
	rand.Read(init)
	k := sha256.Sum256(append(append([]byte{}, init[8:40]...), secret...))
	cEnc := ctr(k[:], init[40:56])
	pl := append([]byte{}, init...)
	copy(pl[56:60], []byte{0xdd, 0xdd, 0xdd, 0xdd})
	binary.LittleEndian.PutUint16(pl[60:], uint16(0xfffd))
	enc := make([]byte, 64)
	cEnc.XORKeyStream(enc, pl)
	hs := append(append([]byte{}, init[:56]...), enc[56:]...)
	r := rev(init[8:56])
	kd := sha256.Sum256(append(append([]byte{}, r[:32]...), secret...))
	cDec := ctr(kd[:], r[32:48])

	tag, idx, c, ok := tgParse(hs, secret)
	if !ok || idx != -3 || tag[0] != 0xdd {
		t.Fatal(ok, idx, tag)
	}
	relay := tgRelay(tag, idx, &c)
	dk := ctr(relay[8:40], relay[40:56])
	rp := make([]byte, 64)
	dk.XORKeyStream(rp, relay)
	if rp[56] != 0xdd || int16(binary.LittleEndian.Uint16(rp[60:])) != -3 {
		t.Fatal("DC не прочитал init", rp[56:64])
	}
	msg := []byte("hello telegram, this is a message")
	up := make([]byte, len(msg))
	cEnc.XORKeyStream(up, msg)
	p := make([]byte, len(up))
	c.cltDec.XORKeyStream(p, up)
	c.tgEnc.XORKeyStream(p, p)
	got := make([]byte, len(p))
	dk.XORKeyStream(got, p)
	if !bytes.Equal(got, msg) {
		t.Fatal("upstream", got)
	}
	rr := rev(relay[8:56])
	dcEnc := ctr(rr[:32], rr[32:48])
	back := make([]byte, len(msg))
	dcEnc.XORKeyStream(back, msg)
	c.tgDec.XORKeyStream(back, back)
	c.cltEnc.XORKeyStream(back, back)
	cDec.XORKeyStream(back, back)
	if !bytes.Equal(back, msg) {
		t.Fatal("downstream", back)
	}
}

func TestTgSplit(t *testing.T) {
	a := append([]byte{2}, make([]byte, 8)...)
	a = append(a, 1, 0, 0, 0, 0)
	pk, rest := tgSplit(append(a, 3), true)
	if len(pk) != 2 || len(pk[0]) != 9 || len(pk[1]) != 5 || len(rest) != 1 {
		t.Fatal(len(pk), len(rest))
	}
	b := append([]byte{8, 0, 0, 0}, make([]byte, 8)...)
	pk, rest = tgSplit(append(b, 5, 0, 0), false)
	if len(pk) != 1 || len(pk[0]) != 12 || len(rest) != 3 {
		t.Fatal(len(pk), len(rest))
	}
}

func TestWSFrames(t *testing.T) {
	x, y := net.Pipe()
	a, b := &wsConn{c: x, r: bufio.NewReader(x)}, &wsConn{c: y, r: bufio.NewReader(y)}
	for _, n := range []int{10, 300, 70000} {
		d := make([]byte, n)
		rand.Read(d)
		go a.send(d)
		g, err := b.recv()
		if err != nil || !bytes.Equal(g, d) {
			t.Fatal(n, err)
		}
	}
}

func TestTgPipeline(t *testing.T) {
	dcl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer dcl.Close()
	tgTCPPort = fmt.Sprint(dcl.Addr().(*net.TCPAddr).Port)
	old := tgIPs[2]
	tgIPs[2] = "127.0.0.1"
	defer func() { tgIPs[2] = old; tgTCPPort = "443" }()
	got := make(chan string, 1)
	go func() {
		c, _ := dcl.Accept()
		defer c.Close()
		relay := make([]byte, 64)
		io.ReadFull(c, relay)
		dec := ctr(relay[8:40], relay[40:56])
		pl := make([]byte, 64)
		dec.XORKeyStream(pl, relay)
		r := rev(relay[8:56])
		enc := ctr(r[:32], r[32:48])
		m := make([]byte, 5)
		io.ReadFull(c, m)
		dec.XORKeyStream(m, m)
		got <- string(m)
		rp := []byte("world")
		enc.XORKeyStream(rp, rp)
		c.Write(rp)
	}()
	secret := bytes.Repeat([]byte{9}, 16)
	rt := &tgRT{cfg: tgCfg{Buf: 64}, secret: secret, pool: map[string]*tgPool{}}
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer pl.Close()
	go func() {
		c, _ := pl.Accept()
		rt.handle(c)
		c.Close()
	}()
	init := make([]byte, 64)
	rand.Read(init)
	k := sha256.Sum256(append(append([]byte{}, init[8:40]...), secret...))
	cEnc := ctr(k[:], init[40:56])
	p := append([]byte{}, init...)
	copy(p[56:60], []byte{0xee, 0xee, 0xee, 0xee})
	binary.LittleEndian.PutUint16(p[60:], 2)
	e := make([]byte, 64)
	cEnc.XORKeyStream(e, p)
	hs := append(append([]byte{}, init[:56]...), e[56:]...)
	r := rev(init[8:56])
	kd := sha256.Sum256(append(append([]byte{}, r[:32]...), secret...))
	cDec := ctr(kd[:], r[32:48])
	c, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := []byte("hello")
	cEnc.XORKeyStream(msg, msg)
	c.Write(append(hs, msg...))
	if g := <-got; g != "hello" {
		t.Fatal("DC получил", g)
	}
	rb := make([]byte, 5)
	io.ReadFull(c, rb)
	cDec.XORKeyStream(rb, rb)
	if string(rb) != "world" {
		t.Fatal("клиент получил", string(rb))
	}
}

func TestTgDeobf(t *testing.T) {
	if g := tgDeobf("virkgj.com"); g != "pclead.co.uk" {
		t.Fatal(g)
	}
	if tgDeobf("x.org") != "" || len(tgDecode([]string{"vmmzovy.com", "bad"})) != 1 {
		t.Fatal("deobf")
	}
}

func TestWSAlive(t *testing.T) {
	x, y := net.Pipe()
	w := &wsConn{c: x, r: bufio.NewReader(x)}
	if !w.alive() {
		t.Fatal("живое соединение признано мёртвым")
	}
	y.Close()
	if w.alive() {
		t.Fatal("закрытое соединение признано живым")
	}
}

func TestTgIsErr(t *testing.T) {
	if !tgIsErr([]byte{1, 0x6c, 0xfe, 0xff, 0xff}, 0xef) || !tgIsErr([]byte{4, 0, 0, 0, 0x53, 0xfe, 0xff, 0xff}, 0xdd) {
		t.Fatal("код ошибки не распознан")
	}
	if tgIsErr([]byte{1, 2, 3, 4, 5}, 0xef) || tgIsErr([]byte{4, 0, 0, 0, 1, 2, 3, 4}, 0xdd) {
		t.Fatal("обычный пакет принят за ошибку")
	}
}

func TestTgDCMap203(t *testing.T) {
	m, err := tgDCMap("203:91.105.192.100\n2:1.2.3.4")
	if err != nil || m[203] != "91.105.192.100" || m[2] != "1.2.3.4" {
		t.Fatal(m, err)
	}
}

func TestTgLinkHost(t *testing.T) {
	if tgLinkHost("10.1.2.3") != "10.1.2.3" || net.ParseIP(tgLinkHost("0.0.0.0")) == nil {
		t.Fatal("tgLinkHost")
	}
}
