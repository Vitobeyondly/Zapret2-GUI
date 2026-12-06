package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdFilesM(t *testing.T) {
	sum := func(s string) string { return gitSum([]byte(s)) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a b.bat":
			w.Write([]byte("new"))
		case "/bad.bat":
			w.Write([]byte("tampered"))
		default:
			t.Errorf("лишний запрос: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	updRaw = srv.URL + "/"
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "lists"), 0755)
	os.WriteFile(filepath.Join(d, "a b.bat"), []byte("old"), 0644)
	os.WriteFile(filepath.Join(d, "same.bat"), []byte("same"), 0644)
	os.WriteFile(filepath.Join(d, "lists", "u.txt"), []byte("mine"), 0644)
	m := updMan{Base: srv.URL + "/", Files: map[string]string{
		"a b.bat": sum("new"), "same.bat": sum("same"), "bad.bat": sum("good"),
		"lists/u.txt": sum("other"), "../evil.bat": sum("x"), "docs/x.jpg": sum("x"),
	}}
	if n := updFilesM(m, d); n != 1 {
		t.Fatal("заменено", n)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "a b.bat")); string(b) != "new" {
		t.Fatal(string(b))
	}
	if _, e := os.Stat(filepath.Join(d, "bad.bat")); e == nil {
		t.Fatal("файл с неверным хешем записан")
	}
}
