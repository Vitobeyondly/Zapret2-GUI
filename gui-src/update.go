package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	appVersion = "2.1.4"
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
