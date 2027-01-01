package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGameCfg(t *testing.T) {
	root = t.TempDir()
	os.MkdirAll(filepath.Join(root, "utils"), 0755)
	w := func(s string) { os.WriteFile(filepath.Join(root, "utils", "game_filter.enabled"), []byte(s), 0644) }
	if m, _, _ := gameCfg(); m != "disabled" {
		t.Fatal("нет файла")
	}
	w("mode=disabled\r\ntcp=1024-65535\r\nudp=1024-65535\r\n")
	if m, _, _ := gameCfg(); m != "disabled" {
		t.Fatal("mode=disabled")
	}
	w("mode=tcp\r\ntcp=1024-1934,1936-65535\r\nudp=99999\r\n")
	if m, tc, u := gameCfg(); m != "tcp" || tc != "1024-1934,1936-65535" || u != "1024-65535" {
		t.Fatal(m, tc, u)
	}
	w("udp\r\n")
	if m, _, _ := gameCfg(); m != "udp" {
		t.Fatal("bare udp")
	}
	w("mode=tcp\r\ntcp=2000-3000\r\n")
	setGame("all")
	if m, tc, _ := gameCfg(); m != "all" || tc != "2000-3000" {
		t.Fatal("диапазон потерян", m, tc)
	}
}
