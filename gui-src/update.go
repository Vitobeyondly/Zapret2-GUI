package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	appVersion = "2.1.10"
	updAPI     = "https://api.github.com/repos/Vitobeyondly/Zapret2-GUI/releases?per_page=5"
	updPrefix  = "https://github.com/Vitobeyondly/Zapret2-GUI/"
	updExe     = "ZapretGUI.exe"
)

var numRe = regexp.MustCompile(`\d+`)

func newer(a, b string) bool {
	x, y := numRe.FindAllString(a, -1), numRe.FindAllString(b, -1)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			q, _ = strconv.Atoi(y[i])
		}
		if p != q {
			return p > q
		}
	}
	return false
}

type relInfo struct {
	Tag    string `json:"tag_name"`
	Name   string `json:"name"`
	Draft  bool   `json:"draft"`
	URL    string `json:"html_url"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

var verRe = regexp.MustCompile(`\d+\.\d+`)

func relVer(r relInfo) string {
	if verRe.MatchString(r.Tag) {
		return r.Tag
	}
	return r.Name
}

func updAsset(r relInfo) string {
	zipURL := ""
	for _, a := range r.Assets {
		if !strings.HasPrefix(a.URL, updPrefix) {
			continue
		}
		if strings.EqualFold(a.Name, updExe) {
			return a.URL
		}
		if strings.HasSuffix(strings.ToLower(a.Name), ".zip") && zipURL == "" {
			zipURL = a.URL
		}
	}
	return zipURL
}

func updLatest() (relInfo, error) {
	var r relInfo
	rq, _ := http.NewRequest("GET", updAPI, nil)
	rq.Header.Set("User-Agent", "ZapretGUI")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(rq)
	if err != nil {
		return r, errors.New("GitHub недоступен")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return r, nil
	}
	if resp.StatusCode != 200 {
		return r, fmt.Errorf("GitHub ответил %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var all []relInfo
	if json.Unmarshal(b, &all) != nil {
		return r, errors.New("не удалось разобрать ответ GitHub")
	}
	for _, x := range all {
		if !x.Draft && x.Tag != "" && strings.HasPrefix(x.URL, updPrefix) {
			return x, nil
		}
	}
	return r, nil
}

func updCheck() (map[string]any, error) {
	r, err := updLatest()
	if err != nil {
		return nil, err
	}
	return map[string]any{"new": newer(relVer(r), appVersion), "asset": updAsset(r) != "", "latest": relVer(r), "cur": appVersion}, nil
}

func exeFrom(data []byte) ([]byte, error) {
	if len(data) > 2 && data[0] == 'M' && data[1] == 'Z' {
		return data, nil
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("неизвестный формат файла")
	}
	for _, f := range z.File {
		if strings.EqualFold(f.Name[strings.LastIndexAny(f.Name, "/\\")+1:], updExe) && f.UncompressedSize64 < 200<<20 {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			b, err := io.ReadAll(io.LimitReader(rc, 200<<20))
			if err == nil && len(b) > 2 && b[0] == 'M' && b[1] == 'Z' {
				return b, nil
			}
			return nil, errors.New("в архиве повреждённый exe")
		}
	}
	return nil, errors.New("в архиве нет " + updExe)
}

// updFiles распаковывает из zip все файлы пакета рядом с программой, кроме самого exe.
// Пользовательское не трогаем: gui-state.json, utils/*.enabled; lists/ — только новые файлы.
func updFiles(data []byte, dir string) (n int, err error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return 0, nil // не zip — обновляется один exe
	}
	pre, found := "", false
	for _, f := range z.File {
		if i := strings.LastIndex(f.Name, "/"); strings.EqualFold(f.Name[i+1:], updExe) {
			pre, found = f.Name[:i+1], true
			break
		}
	}
	if !found {
		return 0, nil
	}
	for _, f := range z.File {
		rel := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), pre)
		l := strings.ToLower(rel)
		if f.FileInfo().IsDir() || rel == f.Name && pre != "" || f.UncompressedSize64 > 200<<20 || updSkip(rel) {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if _, e := os.Stat(dst); e == nil && strings.HasPrefix(l, "lists/") {
			continue
		}
		rc, e := f.Open()
		if e != nil {
			continue
		}
		b, e := io.ReadAll(io.LimitReader(rc, 200<<20))
		rc.Close()
		if e != nil {
			continue
		}
		if updPut(dst, rel, b) {
			n++
		}
	}
	return n, nil
}

// updSkip — файлы, которые обновление не трогает (пользовательское, оформление репозитория, сам exe, небезопасные пути).
func updSkip(rel string) bool {
	l := strings.ToLower(rel)
	return rel == "" || strings.Contains(rel, "..") || strings.HasPrefix(rel, "/") || strings.Contains(rel, ":") ||
		l == strings.ToLower(updExe) || l == "gui-state.json" || strings.HasPrefix(l, "docs/") || l == "readme.md" || l == ".gitignore" ||
		strings.HasPrefix(l, "utils/") && strings.HasSuffix(l, ".enabled")
}

// updPut атомарно заменяет файл; занятый (запущенный winws2, драйвер) переименовывается в .old.
func updPut(dst, rel string, b []byte) bool {
	os.MkdirAll(filepath.Dir(dst), 0755)
	if e := os.WriteFile(dst+".new", b, 0644); e != nil {
		return false
	}
	if os.Remove(dst) != nil {
		os.Remove(dst + ".old")
		os.Rename(dst, dst+".old")
	}
	if os.Rename(dst+".new", dst) != nil {
		os.Remove(dst + ".new")
		logf("Обновление: не удалось заменить %s", rel)
		return false
	}
	return true
}

// updMan: base — адрес файлов, files — путь → git-хеш блоба (SHA-1 "blob <size>\\0<данные>"), как в дереве репозитория.
type updMan struct {
	Base  string
	Files map[string]string
}

var (
	updRaw     = "https://raw.githubusercontent.com/Vitobeyondly/Zapret2-GUI/"
	updTreeAPI = "https://api.github.com/repos/Vitobeyondly/Zapret2-GUI/git/trees/HEAD?recursive=1"
)

func gitSum(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// updTree берёт список файлов и хеши прямо из репозитория (ветка по умолчанию) — отдельный файл в релизе не нужен.
func updTree() (m updMan, ok bool) {
	rq, _ := http.NewRequest("GET", updTreeAPI, nil)
	rq.Header.Set("User-Agent", "ZapretGUI")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(rq)
	if err != nil {
		return m, false
	}
	defer resp.Body.Close()
	var t struct {
		Truncated bool
		Tree      []struct{ Path, Type, Sha string }
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 || json.Unmarshal(b, &t) != nil || t.Truncated {
		return m, false
	}
	m = updMan{Base: updRaw + "HEAD/", Files: map[string]string{}}
	for _, e := range t.Tree {
		if e.Type == "blob" && !strings.HasPrefix(e.Path, "gui-src/") {
			m.Files[e.Path] = e.Sha
		}
	}
	return m, true
}

func updFilesM(m updMan, dir string) (n int) {
	if !strings.HasPrefix(m.Base, updRaw) || !strings.HasSuffix(m.Base, "/") {
		return 0
	}
	cl := &http.Client{Timeout: 2 * time.Minute}
	for rel, sum := range m.Files {
		rel = strings.ReplaceAll(rel, "\\", "/")
		if updSkip(rel) {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if old, e := os.ReadFile(dst); e == nil {
			if strings.HasPrefix(strings.ToLower(rel), "lists/") || gitSum(old) == strings.ToLower(sum) {
				continue // списки — только новые файлы; совпавший хеш — файл актуален
			}
		}
		resp, e := cl.Get(m.Base + (&url.URL{Path: rel}).EscapedPath())
		if e != nil {
			continue
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || gitSum(b) != strings.ToLower(sum) {
			logf("Обновление: %s не прошёл проверку, пропущен", rel)
			continue
		}
		if updPut(dst, rel, b) {
			n++
		}
	}
	return n
}

func updInstall() error {
	r, err := updLatest()
	if err != nil {
		return err
	}
	u := updAsset(r)
	if u == "" || !newer(relVer(r), appVersion) {
		return errors.New("нет новой версии")
	}
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("загрузка: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		return err
	}
	b, err := exeFrom(data)
	if err != nil {
		return err
	}
	if len(b) < 1<<20 {
		return errors.New("загруженный exe слишком мал")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	stopAll()
	n, _ := updFiles(data, filepath.Dir(self))
	if m, ok := updTree(); ok && n == 0 {
		n = updFilesM(m, filepath.Dir(self))
	}
	if n > 0 {
		logf("Обновление: заменено файлов пакета — %d", n)
	}
	if err := os.WriteFile(self+".new", b, 0755); err != nil {
		return err
	}
	os.Remove(self + ".old")
	if err := os.Rename(self, self+".old"); err != nil {
		os.Remove(self + ".new")
		return err
	}
	if err := os.Rename(self+".new", self); err != nil {
		os.Rename(self+".old", self)
		return err
	}
	if err := exec.Command(self, "-updated").Start(); err != nil {
		return err
	}
	logf("Обновление до %s, перезапуск", relVer(r))
	go func() {
		time.Sleep(400 * time.Millisecond)
		trayRemove()
		os.Exit(0)
	}()
	return nil
}
