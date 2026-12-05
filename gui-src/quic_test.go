package main

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestQuicKeys(t *testing.T) {
	d, _ := hex.DecodeString("8394c8f03e515708")
	k, iv, hp := quicClientKeys(d)
	if hex.EncodeToString(k) != "1f369613dd76d5467730efcbe3b1a22d" || hex.EncodeToString(iv) != "fa044b2f42a3fd3b46fb255c" || hex.EncodeToString(hp) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatal(hex.EncodeToString(k), hex.EncodeToString(iv), hex.EncodeToString(hp))
	}
}

func TestQuicPacket(t *testing.T) {
	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ch, err := quicClientHello("www.google.com", scid)
	if err != nil || len(ch) < 200 {
		t.Fatal(err, len(ch))
	}
	p := quicInitial([]byte{9, 9, 9, 9, 9, 9, 9, 9}, scid, ch)
	if len(p) != 1200 && len(p) < 1200 {
		t.Fatal(len(p))
	}
	if !bytes.Contains(ch, []byte("www.google.com")) {
		t.Fatal("нет SNI")
	}
}
