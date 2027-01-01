package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type cand struct {
	Name string
	Args []string
}

type bcResult struct {
	Cand  cand
	OK    int
	Total int
	Hosts map[string]int
}

var groupNames = map[string]string{"google": "YouTube / Google (list-google)", "discord": "Discord Media (discord.media)", "general": "Остальные (list-general)"}

type bcState struct {
	Running bool
	Done    bool
	Cur     int
	Total   int
	Log     []string
	Blocked []string
	Results []bcResult
	Notes   []map[string]any
	HTTP    []string
	QUIC    []string
	cancel  context.CancelFunc
}

var (
	bc   bcState
	bcMu sync.Mutex
)

func bcLog(f string, a ...any) {
	bcMu.Lock()
	bc.Log = append(bc.Log, fmt.Sprintf(f, a...))
	if len(bc.Log) > 400 {
		bc.Log = bc.Log[len(bc.Log)-400:]
	}
	bcMu.Unlock()
}

func genCands(level string) []cand {
	var c []cand
	add := func(name string, args ...string) { c = append(c, cand{name, args}) }

	if _, err := os.Stat(filepath.Join(root, "lua", "wssize-compensate.lua")); err == nil {
		const w = "wssize:wsize=1:scale=1"
		add("YouTube WS: zero4 fake + multidisorder 1,midsld", w, "fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5", "multidisorder:pos=1,midsld:ip_id=zero")
		add("YouTube WS: multidisorder 1,midsld-1", w, "multidisorder:pos=1,midsld-1:ip_id=zero")
		add("YouTube WS: fake md5 sni=google + multidisorder", w, "fake:blob=fake_default_tls:tcp_md5:repeats=11:tls_mod=rnd,dupsid,sni=www.google.com", "multidisorder:pos=1,midsld")
		add("YouTube WS: fake ts + multisplit seqovl 681", w, "fake:blob=tls_google:tcp_ts=-1000000:repeats=8", "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google")
	}
	known := knownCands()
	c = append(c, known...)
	if len(known) == 0 {
		add("TestA_Beta: fake ts + multisplit seqovl 681", "fake:blob=tls_google:tcp_ts=-1000000:repeats=8", "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google")
		add("TestA_Beta: fake ts + multisplit seqovl 654", "fake:blob=tls_onetrust:tcp_ts=-1000000:repeats=6", "multisplit:pos=1:seqovl=654:seqovl_pattern=tls_onetrust")
		add("Test_Beta: fake md5 sni=google x11 + multidisorder", "fake:blob=fake_default_tls:tcp_md5:repeats=11:tls_mod=rnd,dupsid,sni=www.google.com", "multidisorder:pos=1,midsld")
		add("TestA: fake md5 x11 + multidisorder 1,midsld", "fake:blob=fake_default_tls:tcp_md5:repeats=11", "multidisorder:pos=1,midsld")
		add("TestA: fake md5 x6 + multidisorder midsld", "fake:blob=fake_default_tls:tcp_md5:repeats=6", "multidisorder:pos=midsld")
		add("TestA: fake md5 seq-10000 + multidisorder midsld", "fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6", "multidisorder:pos=midsld")
		add("multisplit seqovl 681 (google)", "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google")
		add("multisplit seqovl 568 (4pda)", "multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda")
	}
	foolings := []string{"tcp_md5", "tcp_ts=-1000000", "tcp_seq=-10000", "ip_autottl=-2,3-20", "badsum"}
	for _, p := range []string{"1", "2", "midsld", "1,midsld", "sniext+1"} {
		add("multisplit pos="+p, "multisplit:pos="+p)
		add("multidisorder pos="+p, "multidisorder:pos="+p)
	}
	if level == "veryquick" {
		for _, f := range foolings {
			add("fake "+f, "fake:blob=fake_default_tls:"+f+":repeats=6")
		}
		return c
	}
	for _, sp := range []string{"fakedsplit:pos=1", "fakedsplit:pos=midsld", "fakeddisorder:pos=1,midsld"} {
		add(sp, sp)
	}
	blobs := []string{"fake_default_tls", "tls_google", "tls_onetrust"}
	if level == "standard" || level == "force" {
		blobs = append(blobs, "tls_4pda", "tls_sferum", "tls_google2")
	}
	for _, b := range blobs {
		for _, f := range foolings {
			fk := "fake:blob=" + b + ":" + f + ":repeats=6"
			add("fake("+b+") "+f, fk)
			add("fake("+b+") "+f+" + multisplit 1", fk, "multisplit:pos=1")
			add("fake("+b+") "+f+" + multidisorder 1,midsld", fk, "multidisorder:pos=1,midsld")
		}
	}
	for _, s := range []struct{ n, b string }{{"681", "tls_google"}, {"654", "tls_onetrust"}, {"568", "tls_4pda"}, {"480", "tls_sferum"}} {
		add("multisplit seqovl="+s.n+" ("+s.b+")", "multisplit:pos=1:seqovl="+s.n+":seqovl_pattern="+s.b)
		for _, f := range foolings[:3] {
			add("fake+multisplit seqovl="+s.n+" "+f, "fake:blob="+s.b+":"+f+":repeats=6", "multisplit:pos=1:seqovl="+s.n+":seqovl_pattern="+s.b)
		}
	}
	for _, f := range foolings[:3] {
		add("hostfakesplit www.google.com "+f, "hostfakesplit:host=www.google.com:"+f)
	}
	if level == "force" {
		for _, r := range []string{"11"} {
			for _, f := range foolings {
				add("fake "+f+" x"+r+" + multidisorder midsld", "fake:blob=fake_default_tls:"+f+":repeats="+r, "multidisorder:pos=midsld")
			}
		}
	}
	return c
}

func knownCands() []cand { return knownChains("tls") }

func knownChains(kind string) []cand {
	var out []cand
	seen := map[string]bool{}
	files := []string{"TestA", "TestA_Beta", "Test_Beta", "Beeline_Moscow", "general (ALT13)", "general (EXP)", "general (FAKE TLS AUTO ALT3)"}
	if kind != "tls" {
		files = []string{"general", "TestA", "TestA_Beta", "Test_Beta", "Beeline_Moscow"}
		m, _ := filepath.Glob(filepath.Join(root, "general (*).bat"))
		for _, p := range m {
			files = append(files, strings.TrimSuffix(filepath.Base(p), ".bat"))
		}
	}
	want := map[string]string{"tls": "tls_client_hello", "http": "http_req", "quic": "quic_initial"}[kind]
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(root, f+".bat"))
		if err != nil {
			continue
		}
		short := strings.TrimSuffix(strings.TrimPrefix(f, "general ("), ")")
		txt := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r", ""), "^\n", " ")
		for _, seg := range strings.Split(txt, "--new") {
			var args []string
			port, cur := false, false
			for _, w := range strings.Fields(seg) {
				switch {
				case strings.HasPrefix(w, "--filter-tcp="):
					v := strings.Split(strings.TrimPrefix(w, "--filter-tcp="), ",")
					for _, p := range v {
						port = port || kind == "tls" && (p == "443" || p == "2053") || kind == "http" && p == "80"
					}
				case strings.HasPrefix(w, "--filter-udp="):
					port = port || kind == "quic" && strings.TrimPrefix(w, "--filter-udp=") == "443"
				case strings.HasPrefix(w, "--payload="):
					cur = strings.Contains(w, want)
				case cur && strings.HasPrefix(w, "--lua-desync="):
					args = append(args, strings.TrimPrefix(w, "--lua-desync="))
				}
			}
			if !port || len(args) == 0 {
				continue
			}
			if _, err := desyncOf(args); err != nil {
				continue
			}
			id := strings.Join(args, "|")
			if !seen[id] {
				seen[id] = true
				out = append(out, cand{short + ": " + strings.Join(args, " + "), args})
			}
		}
	}
	return out
}

func tlsOpen(host string, ver uint16) bool {
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.Dial("tcp4", net.JoinHostPort(host, "443"))
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: ver, MaxVersion: ver, InsecureSkipVerify: true})
	if tc.Handshake() != nil {
		return false
	}
	tc.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: curl/8.5\r\nConnection: close\r\n\r\n"))
	buf := make([]byte, 1)
	n, _ := tc.Read(buf)
	return n > 0
}

func httpOpen(host string) bool {
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get("http://" + host + "/")
	if err != nil {
		return false
	}
	defer r.Body.Close()
	if r.StatusCode/100 == 3 {
		if u, err := r.Location(); err == nil && baseDomain(u.Hostname()) != baseDomain(host) {
			return false
		}
	}
	return true
}

func baseDomain(h string) string {
	p := strings.Split(strings.ToLower(h), ".")
	if len(p) > 2 {
		p = p[len(p)-2:]
	}
	return strings.Join(p, ".")
}

func probeWith(hosts []string, f func(string) bool) map[string]int {
	var wg sync.WaitGroup
	var m sync.Mutex
	res := map[string]int{}
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			if f(h) {
				m.Lock()
				res[h] = 1
				m.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return res
}

func probe(hosts []string) map[string]int {
	var wg sync.WaitGroup
	var m sync.Mutex
	res := map[string]int{}
	for _, h := range hosts {
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			wg.Add(1)
			go func(h string, v uint16) {
				defer wg.Done()
				if tlsOpen(h, v) {
					m.Lock()
					res[h]++
					m.Unlock()
				}
			}(h, v)
		}
	}
	wg.Wait()
	return res
}

func listHas(file, host string) bool {
	b, _ := os.ReadFile(filepath.Join(root, "lists", file))
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		l = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "^")))
		if l != "" && !strings.HasPrefix(l, "#") && (host == l || strings.HasSuffix(host, "."+l)) {
			return true
		}
	}
	return false
}

func groupOf(h string) string {
	h = strings.ToLower(h)
	switch {
	case h == "discord.media" || strings.HasSuffix(h, ".discord.media"):
		return "discord"
	case listHas("list-google.txt", h):
		return "google"
	}
	return "general"
}

func groupScore(r bcResult, g string) (ok, tot int) {
	for h, n := range r.Hosts {
		if groupOf(h) == g {
			ok += n
		}
	}
	return
}

func winwsArgsKind(kind, domains string, desync []string) []string {
	a := []string{"--blob=zero4:0x00000000", `--lua-init=@..\lua\blobs.lua`, `--lua-init=@..\lua\zapret-lib.lua`, `--lua-init=@..\lua\zapret-antidpi.lua`}
	if kind == "http" {
		a = append([]string{"--wf-tcp-out=80"}, a...)
		a = append(a, "--filter-tcp=80", "--filter-l7=http", "--hostlist-domains="+domains, "--out-range=-d10", "--payload=http_req")
	} else {
		a = append([]string{"--wf-udp-out=443"}, a...)
		a = append(a, "--filter-udp=443", "--filter-l7=quic", "--hostlist-domains="+domains, "--payload=quic_initial")
	}
	for _, d := range desync {
		a = append(a, "--lua-desync="+d)
	}
	return a
}

func winwsArgs(domains string, desync []string) []string {
	a := []string{"--wf-tcp-out=443", "--blob=zero4:0x00000000",
		`--lua-init=@..\lua\blobs.lua`, `--lua-init=@..\lua\zapret-lib.lua`, `--lua-init=@..\lua\zapret-antidpi.lua`}
	ws := len(desync) > 0 && strings.HasPrefix(desync[0], "wssize")
	if ws {
		a = append(a, "--wf-tcp-empty=1", "--ipcache-hostname=1", `--lua-init=@..\lua\wssize-compensate.lua`, `--lua-init=@..\lua\wssize-retry.lua`,
			"--filter-tcp=443", "--filter-l7=tls", "--hostlist-domains="+domains,
			"--payload=all", "--in-range=-s1", "--lua-desync=wssize_first_retry", "--lua-desync=wssize_compensate", "--in-range=x", "--lua-desync="+desync[0], "--payload=tls_client_hello")
		desync = desync[1:]
	} else {
		a = append(a, "--filter-tcp=443", "--filter-l7=tls", "--hostlist-domains="+domains, "--out-range=-d10", "--payload=tls_client_hello")
	}
	for _, d := range desync {
		a = append(a, "--lua-desync="+d)
	}
	return a
}

func bcStart(domains, level string) error {
	bcMu.Lock()
	if bc.Running {
		bcMu.Unlock()
		return errors.New("проверка уже идёт")
	}
	hosts := strings.Fields(domains)
	if len(hosts) == 0 {
		bcMu.Unlock()
		return errors.New("укажите домены")
	}
	if _, err := os.Stat(filepath.Join(root, "bin", "winws2.exe")); err != nil {
		bcMu.Unlock()
		return errors.New("не найден bin\\winws2.exe")
	}
	ctx, cancel := context.WithCancel(context.Background())
	bc = bcState{Running: true, cancel: cancel}
	bcMu.Unlock()
	prev := prevRun{svc: func() bool { s, _ := serviceInfo(); return s == "running" }(), run: isRunning(), sel: readState().Selected}
	run("", "net", "stop", "zapret")
	killAll()
	logf("BlockCheck запущен (%s)", level)
	go bcWorker(ctx, hosts, level, prev)
	return nil
}

type prevRun struct {
	svc, run bool
	sel      string
}

var bcNotice string

func bcWorker(ctx context.Context, hosts []string, level string, prev prevRun) {
	defer func() {
		bcMu.Lock()
		bc.Running, bc.Done = false, true
		n := len(bc.Results)
		bcMu.Unlock()
		killAll()
		msg := "Проверка завершена: рабочих стратегий не найдено."
		if n > 0 {
			if name, err := bcApply("", false); err == nil {
				msg = "Найдена стратегия — сохранена как " + name + " (перезаписывается при каждой проверке)."
			}
		}

		switch {
		case prev.svc:
			run("", "net", "start", "zapret")
			msg += " Служба запущена снова."
		case prev.run && validStrategy(prev.sel):
			startStrategy(prev.sel)
			msg += " Прежний обход возвращён."
		}
		bcMu.Lock()
		bcNotice = msg
		bcMu.Unlock()
		logf("BlockCheck завершён. %s", msg)
	}()
	bcTLS(ctx, hosts, level)
	for _, k := range []string{"http", "quic"} {
		if ctx.Err() == nil {
			bcExtra(ctx, k, hosts)
		}
	}
}

func bcTLS(ctx context.Context, hosts []string, level string) {
	bcLog("Проверка TLS без обхода (%d доменов)…", len(hosts))
	var blocked []string
	base := probe(hosts)
	for _, h := range hosts {
		if base[h] < 2 {
			blocked = append(blocked, h)
			bcLog("  ✗ %s — блокируется [%s]", h, groupNames[groupOf(h)])
		} else {
			bcLog("  ✓ %s — открыт без обхода", h)
		}
	}
	if len(blocked) == 0 {
		bcLog("Все домены открываются без обхода — стратегия не нужна.")
		return
	}
	bcMu.Lock()
	bc.Blocked = blocked
	bcMu.Unlock()
	need := map[string]int{}
	for _, h := range blocked {
		need[groupOf(h)] += 2
	}
	best := map[string]int{}
	cs := genCands(level)
	bcMu.Lock()
	bc.Total = len(cs)
	bcMu.Unlock()
	csv := strings.Join(blocked, ",")
	for i, c := range cs {
		if ctx.Err() != nil {
			bcLog("Остановлено пользователем.")
			return
		}
		bcMu.Lock()
		bc.Cur = i + 1
		bcMu.Unlock()
		if strings.HasPrefix(c.Args[0], "wssize") && need["google"] == 0 {
			continue
		}
		cmd := exec.Command(filepath.Join(root, "bin", "winws2.exe"), winwsArgs(csv, c.Args)...)
		cmd.Dir = filepath.Join(root, "bin")
		setup(cmd, "")
		if err := cmd.Start(); err != nil {
			bcLog("Не удалось запустить winws2: %v", err)
			return
		}
		dead := make(chan struct{})
		go func() { cmd.Wait(); close(dead) }()
		select {
		case <-dead:
			bcLog("winws2 завершился сразу для «%s» — пропуск", c.Name)
			continue
		case <-time.After(1500 * time.Millisecond):
		}
		hs := probe(blocked)
		cmd.Process.Kill()
		<-dead
		time.Sleep(200 * time.Millisecond)
		sum := 0
		for _, n := range hs {
			sum += n
		}
		if sum == 0 {
			continue
		}
		r := bcResult{c, sum, len(blocked) * 2, hs}
		bcMu.Lock()
		bc.Results = append(bc.Results, r)
		bcMu.Unlock()
		bcLog("[%d/%d] %s → %d/%d", i+1, len(cs), c.Name, sum, r.Total)
		for g := range need {
			if ok, _ := groupScore(r, g); ok > best[g] {
				best[g] = ok
			}
		}
		done := true
		for g, n := range need {
			if best[g] < n {
				done = false
			}
		}
		if done {
			bcLog("Для всех групп найдено полное покрытие — останавливаюсь.")
			return
		}
	}
	bcLog("Перебор завершён.")
}

func bcBest(g string) (cand, int, int, bool) {
	var bc0 cand
	bestOK, tot, found := 0, 0, false
	for _, r := range bc.Results {
		ok, t := groupScore(r, g)
		_ = t
		if ok > bestOK {
			bestOK, bc0, found = ok, r.Cand, true
		}
	}
	for _, h := range bc.Blocked {
		if groupOf(h) == g {
			tot += 2
		}
	}
	return bc0, bestOK, tot, found
}

func bcStatus() any {
	bcMu.Lock()
	defer bcMu.Unlock()
	res := append([]bcResult(nil), bc.Results...)
	for i := 1; i < len(res); i++ {
		for j := i; j > 0 && res[j].OK > res[j-1].OK; j-- {
			res[j], res[j-1] = res[j-1], res[j]
		}
	}
	if len(res) > 12 {
		res = res[:12]
	}
	rows := []map[string]any{}
	for _, r := range res {
		rows = append(rows, map[string]any{"name": r.Cand.Name, "ok": r.OK, "total": r.Total, "id": candID(r.Cand)})
	}
	groups := []map[string]any{}
	for _, g := range []string{"google", "discord", "general"} {
		if c, ok, tot, found := bcBest(g); tot > 0 {
			n := "—"
			if found {
				n = c.Name
			}
			groups = append(groups, map[string]any{"group": groupNames[g], "name": n, "ok": ok, "total": tot})
		}
	}
	return map[string]any{"running": bc.Running, "done": bc.Done, "cur": bc.Cur, "total": bc.Total,
		"log": bc.Log, "blocked": bc.Blocked, "results": rows, "groups": append(groups, bc.Notes...)}
}

func candID(c cand) string { return strings.Join(c.Args, "|") }

func bcStop() {
	bcMu.Lock()
	if bc.cancel != nil {
		bc.cancel()
	}
	bcMu.Unlock()
}

func desyncOf(args []string) (string, error) {
	ds := ""
	for _, a := range args {
		if !(strings.HasPrefix(a, "fake") || strings.HasPrefix(a, "wssize") || strings.HasPrefix(a, "multi") || strings.HasPrefix(a, "hostfake") || strings.HasPrefix(a, "send") || strings.HasPrefix(a, "udplen") || strings.HasPrefix(a, "quic_upgrade")) || strings.ContainsAny(a, "\"&|<>^% ") {
			return "", errors.New("недопустимая стратегия")
		}
		ds += " --lua-desync=" + a
	}
	return strings.TrimSpace(ds), nil
}

func bcApply(id string, selectIt bool) (string, error) {
	bcMu.Lock()
	defer bcMu.Unlock()
	if len(bc.Results) == 0 && id == "" {
		return "", errors.New("нет подходящих стратегий")
	}
	pick := map[string]string{}
	var overall string
	if id != "" {
		overall = id
	} else {
		top := -1
		for _, r := range bc.Results {
			if r.OK > top {
				top, overall = r.OK, candID(r.Cand)
			}
		}
	}
	for _, g := range []string{"google", "discord", "general"} {
		pick[g] = overall
		if id == "" {
			if c, _, _, found := bcBest(g); found {
				pick[g] = candID(c)
			}
		}
	}
	d := map[string]string{}
	for g, v := range pick {
		ch := strings.Split(v, "|")
		if g != "google" && strings.HasPrefix(ch[0], "wssize") && len(ch) > 1 {
			ch = ch[1:]
		}
		x, err := desyncOf(ch)
		if err != nil {
			return "", err
		}
		d[g] = x
	}
	name := "BC2_Auto"
	bat, err := genBat(d, bc.HTTP, bc.QUIC)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(root, name+".bat"), []byte(strings.ReplaceAll(bat, "\n", "\r\n")), 0644); err != nil {
		return "", err
	}
	if selectIt {
		saveSel(name)
	}
	logf("Создана стратегия %s", name)
	return name, nil
}

func bcExtra(ctx context.Context, kind string, hosts []string) {
	title, open, port := "HTTP (порт 80)", httpOpen, "http"
	if kind == "quic" {
		title, open, port = "QUIC (UDP 443)", quicOpen, "quic"
	}
	bcLog("Проверка %s без обхода…", title)
	base := probeWith(hosts, open)
	var blocked []string
	for _, h := range hosts {
		if base[h] == 0 {
			blocked = append(blocked, h)
		}
	}
	if len(blocked) == 0 {
		bcLog("  %s: все домены отвечают без обхода — берётся вариант из general.", title)
		return
	}
	if kind == "quic" && len(blocked) == len(hosts) {
		bcLog("  QUIC: ни один домен не ответил без обхода — возможно, он не поддерживается или заблокирован целиком; проверяю стратегии.")
	}
	cs := knownChains(kind)
	if len(cs) > 14 {
		cs = cs[:14]
	}
	csv := strings.Join(blocked, ",")
	bestN, bestI := 0, -1
	for i, c := range cs {
		if ctx.Err() != nil {
			return
		}
		cmd := exec.Command(filepath.Join(root, "bin", "winws2.exe"), winwsArgsKind(port, csv, c.Args)...)
		cmd.Dir = filepath.Join(root, "bin")
		setup(cmd, "")
		if err := cmd.Start(); err != nil {
			bcLog("Не удалось запустить winws2: %v", err)
			return
		}
		dead := make(chan struct{})
		go func() { cmd.Wait(); close(dead) }()
		select {
		case <-dead:
			bcLog("winws2 завершился сразу для «%s» — пропуск", c.Name)
			continue
		case <-time.After(1500 * time.Millisecond):
		}
		n := len(probeWith(blocked, open))
		cmd.Process.Kill()
		<-dead
		time.Sleep(200 * time.Millisecond)
		bcLog("[%s %d/%d] %s → %d/%d", kind, i+1, len(cs), c.Name, n, len(blocked))
		if n > bestN {
			bestN, bestI = n, i
		}
		if n == len(blocked) {
			break
		}
	}
	row := map[string]any{"group": title, "name": "— (берётся из general)", "ok": 0, "total": len(blocked)}
	if bestI >= 0 {
		row["name"], row["ok"] = cs[bestI].Name, bestN
		bcMu.Lock()
		if kind == "http" {
			bc.HTTP = cs[bestI].Args
		} else {
			bc.QUIC = cs[bestI].Args
		}
		bcMu.Unlock()
	}
	bcMu.Lock()
	bc.Notes = append(bc.Notes, row)
	bcMu.Unlock()
}

func chainLines(a []string) string {
	s := ""
	for _, x := range a {
		s += "--lua-desync=" + x + " ^\n"
	}
	return s
}

func swapChain(prof string, tlsChain []string, outRange bool) string {
	ls := strings.SplitAfter(prof, "\n")
	pi, ni := -1, -1
	for i, l := range ls {
		if pi < 0 && strings.HasPrefix(l, "--payload=") {
			pi = i
		}
		if strings.HasPrefix(l, "--new") {
			ni = i
		}
	}
	if pi < 0 || ni < 0 {
		return prof
	}
	orig := strings.Join(ls[pi+1:ni], "")
	s := strings.Join(ls[:pi], "")
	if outRange {
		s += "--out-range=-d10 ^\n"
	}
	s += "--payload=tls_client_hello ^\n" + chainLines(tlsChain)
	if strings.Contains(ls[pi], "http_req") {
		s += "--payload=http_req ^\n" + orig
	}
	return s + strings.Join(ls[ni:], "")
}

func swapQuic(prof string, chain []string) string {
	ls := strings.SplitAfter(prof, "\n")
	pi, ni := -1, -1
	for i, l := range ls {
		if pi < 0 && strings.HasPrefix(l, "--payload=") {
			pi = i
		}
		if strings.HasPrefix(l, "--new") {
			ni = i
		}
	}
	if pi < 0 || ni < 0 {
		return prof
	}
	return strings.Join(ls[:pi+1], "") + chainLines(chain) + strings.Join(ls[ni:], "")
}

func swapHTTP(prof string, chain []string) string {
	i := strings.Index(prof, "--payload=http_req ^\n")
	j := strings.Index(prof, "--new")
	if i < 0 || j < i {
		return prof
	}
	return prof[:i] + "--payload=http_req ^\n" + chainLines(chain) + prof[j:]
}

func genBat(d map[string]string, httpChain, quicChain []string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "general.bat"))
	if err != nil {
		return "", errors.New("не найден general.bat")
	}
	g := strings.ReplaceAll(string(raw), "\r\n", "\n")
	g = strings.NewReplacer(" %YoutubeWSOptions%", "", "%YoutubeWSProfile% ^\n", "").Replace(g)
	idx := strings.Index(g, "--name=\"")
	if idx < 0 {
		return "", errors.New("неожиданный формат general.bat")
	}
	out := g[:idx]
	parts := strings.Split(g[idx:], "\n\n--name=\"")
	for k, p := range parts {
		if k > 0 {
			p = "--name=\"" + p
		}
		name := strings.SplitN(strings.TrimPrefix(p, "--name=\""), "\"", 2)[0]
		args := func(g string) []string { return strings.Split(d[g], " --lua-desync=") }
		tls := func(g string) []string {
			a := args(g)
			a[0] = strings.TrimPrefix(a[0], "--lua-desync=")
			return a
		}
		switch name {
		case "Discord Media":
			p = swapChain(p, tls("discord"), true)
		case "Youtube":
			ch := tls("google")
			gv := ""
			if strings.HasPrefix(ch[0], "wssize") && len(ch) > 1 {
				out = wsHeader(out)
				gv = "--name=\"Googlevideo\" ^\n--filter-tcp=443 ^\n--hostlist-domains=googlevideo.com ^\n--payload=all ^\n--in-range=-s1 ^\n--lua-desync=wssize_first_retry ^\n--lua-desync=wssize_compensate ^\n--in-range=x ^\n--lua-desync=" + ch[0] + " ^\n--payload=tls_client_hello ^\n" + chainLines(ch[1:]) + "--new ^\n\n"
				ch = ch[1:]
			}
			p = gv + swapChain(p, ch, true)
		case "Domain TLS", "IP TLS":
			p = swapChain(p, tls("general"), true)
			if len(httpChain) > 0 {
				p = swapHTTP(p, httpChain)
			}
		case "Domain Quic", "IP Quic":
			if len(quicChain) > 0 {
				p = swapQuic(p, quicChain)
			}
		}
		if !strings.HasSuffix(p, "\n") && k < len(parts)-1 {
			p += "\n"
		}
		if k < len(parts)-1 {
			p += "\n"
		}
		out += p
	}
	return out, nil
}

func wsHeader(h string) string {
	h = strings.Replace(h, "^\n", "^\n--wf-tcp-empty=1 --ipcache-hostname=1 ^\n--blob=zero4:0x00000000 ^\n", 1)
	return strings.Replace(h, "--lua-init=@\"%LUA%zapret-antidpi.lua\" ^\n", "--lua-init=@\"%LUA%zapret-antidpi.lua\" ^\n--lua-init=@\"%LUA%wssize-compensate.lua\" ^\n--lua-init=@\"%LUA%wssize-retry.lua\" ^\n", 1)
}
