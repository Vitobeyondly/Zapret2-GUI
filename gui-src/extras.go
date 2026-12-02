package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func latency(host string) int {
	t := time.Now()
	d := net.Dialer{Timeout: 4 * time.Second}
	c, err := d.Dial("tcp4", net.JoinHostPort(host, "443"))
	if err != nil {
		return -1
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if tc.Handshake() != nil {
		return -1
	}
	return int(time.Since(t).Milliseconds())
}

func checkNet() map[string]int {
	hs := map[string]string{"youtube": "www.youtube.com", "video": "redirector.googlevideo.com", "discord": "discord.com", "gateway": "gateway.discord.gg"}
	res := map[string]int{}
	var m sync.Mutex
	var wg sync.WaitGroup
	for k, h := range hs {
		wg.Add(1)
		go func(k, h string) {
			defer wg.Done()
			v := latency(h)
			m.Lock()
			res[k] = v
			m.Unlock()
		}(k, h)
	}
	wg.Wait()
	return res
}

const hostsURL = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/hosts"

func hostsPath() string { return filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\etc\hosts`) }
func hostsTmp() string  { return filepath.Join(os.TempDir(), "zapret_hosts.txt") }

func hostsCheck() (map[string]any, error) {
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get(hostsURL + "?t=" + time.Now().Format("150405.000"))
	if err != nil {
		return nil, errors.New("не удалось скачать hosts из репозитория: " + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("репозиторий вернул " + resp.Status)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	os.WriteFile(hostsTmp(), b, 0644)
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	cur, _ := os.ReadFile(hostsPath())
	if len(lines) == 0 {
		return nil, errors.New("пустой файл hosts в репозитории")
	}
	ok := strings.Contains(string(cur), lines[0]) && strings.Contains(string(cur), lines[len(lines)-1])
	yt := strings.Contains(strings.ToLower(string(cur)), "youtube.com") || strings.Contains(strings.ToLower(string(cur)), "youtu.be")
	return map[string]any{"uptodate": ok, "lines": len(lines), "youtube": yt}, nil
}

func hostsOpen() error {
	if _, err := os.Stat(hostsTmp()); err != nil {
		hostsCheck()
	}
	if _, err := os.Stat(hostsTmp()); err == nil {
		shellOpen("notepad.exe", `"`+hostsTmp()+`"`)
	}
	return shellOpen("notepad.exe", `"`+hostsPath()+`"`)
}

var userLists = map[string]string{"general": "list-general-user.txt", "exclude": "list-exclude-user.txt", "ipset": "ipset-exclude-user.txt", "main": "list-general.txt", "google": "list-google.txt", "mexclude": "list-exclude.txt", "mipset": "ipset-exclude.txt", "mall": "ipset-all.txt"}

func ensureUserLists() {
	run("", "cmd.exe", "/c", "service.bat", "load_user_lists")
}

func listGet(k string) (string, error) {
	f, ok := userLists[k]
	if !ok {
		return "", errors.New("неизвестный список")
	}
	if strings.HasSuffix(f, "-user.txt") {
		if _, err := os.Stat(filepath.Join(root, "lists", f)); err != nil {
			ensureUserLists()
		}
	}
	b, _ := os.ReadFile(filepath.Join(root, "lists", f))
	return string(b), nil
}

func listSet(k, text string) error {
	f, ok := userLists[k]
	if !ok {
		return errors.New("неизвестный список")
	}
	if strings.TrimSpace(text) == "" {
		text = "# Never leave this file empty\n"
	}
	return os.WriteFile(filepath.Join(root, "lists", f), []byte(strings.ReplaceAll(strings.ReplaceAll(text, "\r", ""), "\n", "\r\n")), 0644)
}

func winwsPID() string {
	out, _ := run("", "tasklist", "/FI", "IMAGENAME eq winws2.exe", "/FO", "CSV", "/NH")
	p := strings.Split(out, ",")
	if len(p) > 1 {
		return strings.Trim(p[1], `"`)
	}
	return ""
}
