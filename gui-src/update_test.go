package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		w    bool
	}{{"v2.1", "2.0", true}, {"v2.0", "2.0", false}, {"2.0.1", "2.0", true}, {"v1.9", "2.0", false}, {"v10.0", "9.9", true}} {
		if newer(c.a, c.b) != c.w {
			t.Fatal(c)
		}
	}
}

func TestRelVer(t *testing.T) {
	if relVer(relInfo{Tag: "Zapret2_GUI", Name: "V2.1A"}) != "V2.1A" || relVer(relInfo{Tag: "v2.3", Name: "x"}) != "v2.3" {
		t.Fatal("relVer")
	}
	if !newer("V2.3A", appVersion) || newer("V2.2A", appVersion) {
		t.Fatal("newer")
	}
}

func TestExeFrom(t *testing.T) {
	if b, err := exeFrom([]byte("MZxx")); err != nil || len(b) != 4 {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.Create("Pkg/ZapretGUI.exe")
	w.Write([]byte("MZabc"))
	z.Close()
	if b, err := exeFrom(buf.Bytes()); err != nil || string(b) != "MZabc" {
		t.Fatal(err)
	}
	if _, err := exeFrom([]byte("junk")); err == nil {
		t.Fatal("мусор принят")
	}
	r := relInfo{Assets: []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	}{{"a.zip", updPrefix + "a.zip"}, {"ZapretGUI.exe", updPrefix + "e"}, {"evil.exe", "https://x/ZapretGUI.exe"}}}
	if updAsset(r) != updPrefix+"e" {
		t.Fatal(updAsset(r))
	}
}

func TestUpdFiles(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range map[string]string{"Pkg/ZapretGUI.exe": "MZ", "Pkg/general.bat": "new", "Pkg/lua/x.lua": "lua", "Pkg/lists/a.txt": "new", "Pkg/lists/b.txt": "b",
		"Pkg/utils/youtube_ws.enabled": "mode=x", "Pkg/gui-state.json": "{}", "Pkg/../evil.txt": "x", "other/z.txt": "z"} {
		w, _ := zw.Create(n)
		w.Write([]byte(c))
	}
	zw.Close()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "lists"), 0755)
	os.MkdirAll(filepath.Join(d, "utils"), 0755)
	os.WriteFile(filepath.Join(d, "general.bat"), []byte("old"), 0644)
	os.WriteFile(filepath.Join(d, "lists", "a.txt"), []byte("mine"), 0644)
	os.WriteFile(filepath.Join(d, "utils", "youtube_ws.enabled"), []byte("mode=ws-fake"), 0644)
	n, err := updFiles(buf.Bytes(), d)
	rd := func(p string) string { b, _ := os.ReadFile(filepath.Join(d, p)); return string(b) }
	if err != nil || n != 3 || rd("general.bat") != "new" || rd("lua/x.lua") != "lua" || rd("lists/b.txt") != "b" ||
		rd("lists/a.txt") != "mine" || rd("utils/youtube_ws.enabled") != "mode=ws-fake" || rd("gui-state.json") != "" || rd("z.txt") != "" {
		t.Fatal(n, err)
	}
	if _, e := os.Stat(filepath.Join(filepath.Dir(d), "evil.txt")); e == nil {
		t.Fatal("zip slip")
	}
}
