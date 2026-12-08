package main

import (
	"bytes"
	"crypto/rand"
	"embed"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui/index.html
var indexHTML []byte

//go:embed ui/themes/*.gif
var themesFS embed.FS

var (
	root     string
	token    string
	lastPing time.Time
	seen     bool
	mu       sync.Mutex
	logLines []string
)

func logf(f string, a ...any) {
	mu.Lock()
	defer mu.Unlock()
	logLines = append(logLines, time.Now().Format("15:04:05  ")+fmt.Sprintf(f, a...))
	if len(logLines) > 300 {
		logLines = logLines[len(logLines)-300:]
	}
}

func run(raw string, name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.Dir = root
	setup(c, raw)
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func ps(script string) (string, error) {
	return run("", "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
}

func startDetached(raw, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Dir = root
	setup(c, raw)
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

func strategies() []string {
	m, _ := filepath.Glob(filepath.Join(root, "*.bat"))
	a, b := []string{}, []string{}
	for _, f := range m {
		n := strings.TrimSuffix(filepath.Base(f), filepath.Ext(f))
		l := strings.ToLower(n)
		if strings.HasPrefix(l, "service") {
			continue
		}
		if strings.HasPrefix(l, "general") {
			b = append(b, n)
		} else {
			a = append(a, n)
		}
	}
	sort.Strings(a)
	sort.Strings(b)
	return append(a, b...)
}

func validStrategy(n string) bool {
	for _, s := range strategies() {
		if s == n {
			return true
		}
	}
	return false
}

func statePath() string { return filepath.Join(root, "gui-state.json") }

type gstate struct {
	Selected, Theme string
	AutoRun         bool
	TgPort          int
	TgSecret        string
	TgAuto          bool
	TgX             tgExtra
}

func trayEnabled() bool { return true }

func readState() gstate {
	var s gstate
	if b, err := os.ReadFile(statePath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func writeState(s gstate) {
	b, _ := json.Marshal(s)
	os.WriteFile(statePath(), b, 0644)
}

func loadSel() string { return readState().Selected }
func saveSel(n string) {
	s := readState()
	s.Selected = n
	writeState(s)
}

var themeList = []string{"default", "newyear", "halloween", "valentine", "spring"}

func autoTheme() string {
	n := time.Now()
	m, d := int(n.Month()), n.Day()
	switch {
	case m == 12, m == 1:
		return "newyear"
	case m == 10 && d >= 20, m == 11 && d <= 2:
		return "halloween"
	case m == 2 && d >= 7 && d <= 15:
		return "valentine"
	case m >= 3 && m <= 5:
		return "spring"
	}
	return "default"
}

func themeInfo() map[string]string {
	mode := readState().Theme
	eff := mode
	if mode == "" || mode == "auto" {
		mode, eff = "auto", autoTheme()
	}
	return map[string]string{"mode": mode, "theme": eff}
}

func setTheme(t string) error {
	ok := t == "auto"
	for _, x := range themeList {
		ok = ok || x == t
	}
	if !ok {
		return errors.New("неизвестная тема")
	}
	s := readState()
	s.Theme = t
	writeState(s)
	return nil
}

var gfRange = regexp.MustCompile(`^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?(,[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?)*$`)

func gfValid(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if !gfRange.MatchString(s) {
		return false
	}
	for _, it := range strings.Split(s, ",") {
		a, b, _ := strings.Cut(it, "-")
		if b == "" {
			b = a
		}
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		if x > 65535 || y > 65535 || x > y {
			return false
		}
	}
	return true
}

func gameCfg() (mode, tcp, udp string) {
	mode, tcp, udp = "disabled", "1024-65535", "1024-65535"
	b, err := os.ReadFile(filepath.Join(root, "utils", "game_filter.enabled"))
	if err != nil {
		return
	}
	var tc, uc string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		k, v, has := strings.Cut(l, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		switch {
		case k == "mode":
			mode = strings.ToLower(strings.TrimSpace(v))
		case k == "all":
			mode = "all"
		case k == "udp" && !has:
			mode = "udp"
		case k == "tcp" && !has:
			mode = "tcp"
		case k == "udp":
			uc = strings.ReplaceAll(v, " ", "")
		case k == "tcp":
			tc = strings.ReplaceAll(v, " ", "")
		}
	}
	if gfValid(tc) {
		tcp = tc
	}
	if gfValid(uc) {
		udp = uc
	}
	if mode != "all" && mode != "tcp" && mode != "udp" {
		mode = "disabled"
	}
	return
}

var ytActs = map[string][2]string{
	"ws-fake":      {"--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero", "--blob=gz:0x00000000"},
	"ws-disorder":  {"--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero", ""},
	"ws-disorder2": {"--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero", ""},
}

// режим читается из того же файла, что и в service.bat
func ytWSMode() string {
	b, err := os.ReadFile(filepath.Join(root, "utils", "youtube_ws.enabled"))
	if err != nil {
		return "ws-disorder"
	}
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && strings.ToLower(strings.TrimSpace(k)) == "mode" {
			if m := strings.ToLower(strings.TrimSpace(v)); ytActs[m][0] != "" {
				return m
			}
		}
	}
	return "disabled"
}

func ytWSArgs(m string) (opts, prof string) {
	a, ok := ytActs[m]
	if !ok {
		return
	}
	opts = strings.TrimSpace(`--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua" ` + a[1])
	prof = "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello " + a[0] + " --new"
	return
}

func setYtWS(m string) error {
	if _, ok := ytActs[m]; !ok && m != "disabled" {
		return errors.New("неверный режим")
	}
	p := filepath.Join(root, "utils", "youtube_ws.enabled")
	os.MkdirAll(filepath.Dir(p), 0755)
	return os.WriteFile(p, []byte("mode="+m+"\r\n"), 0644)
}

func gameMode() string { m, _, _ := gameCfg(); return m }

func setGame(m string) error {
	if m != "disabled" && m != "all" && m != "tcp" && m != "udp" {
		return errors.New("неверный режим")
	}
	_, t, u := gameCfg()
	p := filepath.Join(root, "utils", "game_filter.enabled")
	os.MkdirAll(filepath.Dir(p), 0755)
	return os.WriteFile(p, []byte("mode="+m+"\r\ntcp="+t+"\r\nudp="+u+"\r\n"), 0644)
}

func isRunning() bool {
	out, _ := run("", "tasklist", "/FI", "IMAGENAME eq winws2.exe", "/NH")
	return strings.Contains(strings.ToLower(out), "winws2.exe")
}

func serviceInfo() (string, string) {
	out, err := run("", "sc", "query", "zapret")
	if err != nil && !strings.Contains(out, "STATE") {
		return "none", ""
	}
	st := "stopped"
	if strings.Contains(out, "RUNNING") {
		st = "running"
	}
	strat := ""
	r, _ := run("", "reg", "query", `HKLM\System\CurrentControlSet\Services\zapret`, "/v", "zapret-discord-youtube")
	if m := regexp.MustCompile(`REG_SZ\s+(.+)`).FindStringSubmatch(r); m != nil {
		strat = strings.TrimSpace(m[1])
	}
	return st, strat
}

func killAll() {
	run("", "taskkill", "/IM", "winws2.exe", "/IM", "winws.exe", "/F")
}

func pidIf() string {
	if isRunning() {
		return winwsPID()
	}
	return ""
}

func startStrategy(n string) error { return startStrategy2(n, true) }

func startStrategy2(n string, retry bool) error {
	if !validStrategy(n) {
		return errors.New("стратегия не найдена")
	}
	killAll()
	run("", "netsh", "interface", "tcp", "set", "global", "timestamps=enabled")
	saveSel(n)
	args, err := parseArgs(n)
	if err != nil {
		return err
	}
	bin := filepath.Join(root, "bin")
	exe := filepath.Join(bin, "winws2.exe")
	var out bytes.Buffer
	c := exec.Command(exe)
	c.Dir = bin
	setup(c, `"`+exe+`" `+args)
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
		t := strings.TrimSpace(out.String())
		if len(t) > 400 {
			t = t[len(t)-400:]
		}
		if retry && strings.Contains(t, "referenced by other objects") { // драйвер WinDivert ещё занят прежним процессом
			killAll()
			run("", "net", "stop", "WinDivert")
			run("", "net", "stop", "WinDivert14")
			time.Sleep(time.Second)
			return startStrategy2(n, false)
		}
		return errors.New("winws2 завершился сразу: " + t)
	case <-time.After(900 * time.Millisecond):
	}
	logf("Запущена стратегия: %s", n)
	return nil
}

func parseArgs(n string) (string, error) {
	ensureUserLists()
	b, err := os.ReadFile(filepath.Join(root, n+".bat"))
	if err != nil {
		return "", err
	}
	tcp, udp := "12", "12"
	gm, gt, gu := gameCfg()
	if gm == "all" || gm == "tcp" {
		tcp = gt
	}
	if gm == "all" || gm == "udp" {
		udp = gu
	}
	yo, yp := ytWSArgs(ytWSMode())
	rep := strings.NewReplacer("%YoutubeWSOptions%", yo, "%YoutubeWSProfile%", yp, "%BIN%", `.\`, "%LISTS%", `..\lists\`, "%LUA%", `..\lua\`,
		"%GameFilterTCP%", tcp, "%GameFilterUDP%", udp, "%GameFilter%", tcp)
	args := []string{"--chdir"}
	capture := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if capture == 0 && strings.HasPrefix(strings.ToLower(line), "start ") {
			if i := strings.Index(line, `winws2.exe"`); i >= 0 {
				line = line[i+len(`winws2.exe"`):]
				capture = 1
			}
		}
		if capture == 1 {
			if strings.HasSuffix(line, "^") {
				line = line[:len(line)-1]
			} else {
				capture = 2
			}
			line = strings.TrimSpace(line)
			args = append(args, rep.Replace(line))
			if capture == 2 {
				break
			}
		}
	}
	if capture != 2 {
		return "", errors.New("не удалось прочитать команду winws2 из " + n + ".bat")
	}
	return strings.Join(args, " "), nil
}

func installService(n string) error {
	if !validStrategy(n) {
		return errors.New("стратегия не найдена")
	}
	args, err := parseArgs(n)
	if err != nil {
		return err
	}
	args = strings.ReplaceAll(args, `"`, `\"`)
	bin := filepath.Join(root, "bin") + `\`
	run("", "netsh", "interface", "tcp", "set", "global", "timestamps=enabled")
	run("", "net", "stop", "zapret")
	run("", "sc", "delete", "zapret")
	killAll()
	raw := `sc.exe create zapret binPath= "\"` + bin + `winws2.exe\" ` + args + `" DisplayName= zapret start= auto`
	if out, err := run(raw, "sc.exe"); err != nil {
		return fmt.Errorf("sc create: %s", out)
	}
	run("", "sc", "description", "zapret", "Zapret DPI bypass software")
	run("", "sc", "start", "zapret")
	run("", "reg", "add", `HKLM\System\CurrentControlSet\Services\zapret`, "/v", "zapret-discord-youtube", "/t", "REG_SZ", "/d", n, "/f")
	saveSel(n)
	logf("Служба zapret установлена со стратегией: %s", n)
	return nil
}

// остановка службы, winws2 и драйвера WinDivert — чтобы файлы пакета не были заняты при обновлении
func stopAll() {
	run("", "net", "stop", "zapret")
	killAll()
	for _, s := range []string{"WinDivert", "WinDivert14"} {
		run("", "net", "stop", s)
	}
}

func removeService() {
	run("", "net", "stop", "zapret")
	run("", "sc", "delete", "zapret")
	killAll()
	for _, s := range []string{"WinDivert", "WinDivert14"} {
		run("", "net", "stop", s)
		run("", "sc", "delete", s)
	}
	logf("Служба zapret удалена")
}

var dnsPresets = map[string][]string{
	"cloudflare": {"1.1.1.1", "1.0.0.1"},
	"google":     {"8.8.8.8", "1.1.1.1"},
	"quad9":      {"9.9.9.9", "1.0.0.1"},
}

const adapters = `Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }`

func getDNS() []map[string]string {
	out, _ := ps(adapters + ` | ForEach-Object { $v=(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses -join ', '; $_.Name + '|' + $v }`)
	res := []map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if p := strings.SplitN(strings.TrimSpace(l), "|", 2); len(p) == 2 {
			d := p[1]
			if d == "" {
				d = "авто"
			}
			res = append(res, map[string]string{"name": p[0], "dns": d})
		}
	}
	return res
}

func setDNS(preset string, custom []string) error {
	var script string
	if preset == "auto" {
		script = adapters + ` | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }`
		logf("DNS: сброс на автоматический")
	} else {
		s := dnsPresets[preset]
		if preset == "custom" {
			s = nil
			for _, c := range custom {
				if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil && ip.To4() != nil {
					s = append(s, ip.String())
				}
			}
		}
		if len(s) == 0 {
			return errors.New("неверные адреса DNS")
		}
		script = adapters + ` | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @('` + strings.Join(s, "','") + `') }`
		logf("DNS: %s", strings.Join(s, ", "))
	}
	if out, err := ps(`$ErrorActionPreference='Stop'; if (-not (@(` + adapters + `).Count)) { throw 'нет активных физических адаптеров' }; ` + script + `; Clear-DnsClientCache`); err != nil {
		return errors.New(out)
	}
	return nil
}

type req struct {
	Name, Mode, Preset, Domains, Level, ID, Text string
	Custom                                       []string
}

func api(path string, h func(r req) (any, error)) {
	http.HandleFunc(path, func(w http.ResponseWriter, hr *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		if hr.Header.Get("X-T") != token || !strings.HasPrefix(hr.Host, "127.0.0.1") {
			w.WriteHeader(403)
			enc.Encode(map[string]any{"ok": false, "error": "forbidden"})
			return
		}
		var r req
		if hr.Method == "POST" {
			json.NewDecoder(http.MaxBytesReader(w, hr.Body, 16<<20)).Decode(&r)
		}
		d, err := h(r)
		if err != nil {
			logf("Ошибка: %v", err)
			enc.Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		enc.Encode(map[string]any{"ok": true, "data": d})
	})
}

func openUI(url string) {
	var cands []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
		b := os.Getenv(env)
		if b == "" {
			continue
		}
		cands = append(cands, filepath.Join(b, `Microsoft\Edge\Application\msedge.exe`), filepath.Join(b, `Google\Chrome\Application\chrome.exe`))
	}
	prof := filepath.Join(os.Getenv("LocalAppData"), "ZapretGUI", "profile")
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			cmd := exec.Command(c, "--app="+url, "--window-size=1120,760", "--user-data-dir="+prof, "--no-first-run", "--disable-features=Translate")
			if cmd.Start() == nil {
				return
			}
		}
	}
	startDetached("", "cmd.exe", "/c", "start", "", url)
}

func main() {
	exe, _ := os.Executable()
	root = filepath.Dir(exe)
	if r := os.Getenv("ZROOT"); r != "" {
		root = r
	}
	test := os.Getenv("ZTEST") != ""
	if !test && !isAdmin() {
		relaunchAdmin(exe)
		return
	}
	if self, err := os.Executable(); err == nil {
		filepath.WalkDir(filepath.Dir(self), func(p string, d os.DirEntry, _ error) error {
			if d != nil && !d.IsDir() && strings.HasSuffix(p, ".old") {
				os.Remove(p)
			}
			return nil
		})
	}
	if !test && !singleInstance() {
		return
	}
	tb := make([]byte, 16)
	rand.Read(tb)
	token = hex.EncodeToString(tb)

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	http.HandleFunc("/themes/", func(w http.ResponseWriter, r *http.Request) {
		b, err := themesFS.ReadFile("ui" + r.URL.Path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write(b)
	})
	api("/api/theme", func(r req) (any, error) {
		if r.Name != "" {
			if err := setTheme(r.Name); err != nil {
				return nil, err
			}
		}
		return themeInfo(), nil
	})
	api("/api/autorun", func(r req) (any, error) {
		if err := autostartSet(r.Mode == "on"); err != nil {
			return nil, err
		}
		s := readState()
		s.AutoRun = r.Mode == "on"
		writeState(s)
		return nil, nil
	})
	api("/api/tg/state", func(req) (any, error) { return tgState(), nil })
	api("/api/tg/start", func(req) (any, error) { return nil, tgStart() })
	api("/api/tg/stop", func(req) (any, error) { tgStop(); return nil, nil })
	api("/api/tg/set", func(r req) (any, error) { return nil, tgSet(r.Text) })
	api("/api/tg/test", func(r req) (any, error) { return nil, tgTest(r.Mode) })
	api("/api/tg/secret", func(req) (any, error) {
		b := make([]byte, 16)
		rand.Read(b)
		s := readState()
		s.TgSecret = hex.EncodeToString(b)
		writeState(s)
		if tgRunning() {
			tgStop()
			return nil, tgStart()
		}
		return nil, nil
	})
	api("/api/tg/open", func(req) (any, error) { return nil, shellOpen(tgLink(tgGet()), "") })
	api("/api/upd/check", func(req) (any, error) { return updCheck() })
	api("/api/upd/install", func(req) (any, error) { return nil, updInstall() })
	api("/api/kill", func(req) (any, error) { killAll(); return nil, nil })
	api("/api/win", func(r req) (any, error) { winCmd(r.Name); return nil, nil })
	api("/api/ping", func(req) (any, error) {
		mu.Lock()
		lastPing, seen = time.Now(), true
		mu.Unlock()
		return nil, nil
	})
	api("/api/state", func(req) (any, error) {
		sv, ss := serviceInfo()
		sel := loadSel()
		if !validStrategy(sel) {
			sel = ""
		}
		l := strategies()
		if sel == "" && len(l) > 0 {
			sel = l[0]
		}
		return map[string]any{"running": isRunning(), "service": sv, "serviceStrategy": ss, "strategies": l,
			"selected": sel, "theme": themeInfo()["theme"], "themeMode": themeInfo()["mode"], "game": gameMode(), "ytws": ytWSMode(), "admin": isAdmin(), "autorun": readState().AutoRun, "notice": takeNotice(), "root": root, "pid": pidIf(), "ver": appVersion}, nil
	})
	api("/api/start", func(r req) (any, error) { return nil, startStrategy(r.Name) })
	api("/api/stop", func(req) (any, error) { killAll(); logf("Zapret остановлен"); return nil, nil })
	api("/api/service/install", func(r req) (any, error) { return nil, installService(r.Name) })
	api("/api/service/remove", func(req) (any, error) { removeService(); return nil, nil })
	api("/api/ytws", func(r req) (any, error) { return nil, setYtWS(r.Mode) })
	api("/api/game", func(r req) (any, error) { return nil, setGame(r.Mode) })
	api("/api/service/start", func(req) (any, error) {
		killAll()
		o, e := run("", "net", "start", "zapret")
		if e != nil {
			return nil, errors.New(o)
		}
		return nil, nil
	})
	api("/api/service/stop", func(req) (any, error) {
		o, e := run("", "net", "stop", "zapret")
		killAll()
		if e != nil {
			return nil, errors.New(o)
		}
		return nil, nil
	})
	api("/api/net", func(req) (any, error) { return checkNet(), nil })
	api("/api/hosts/check", func(req) (any, error) { return hostsCheck() })
	api("/api/hosts/open", func(req) (any, error) { return nil, hostsOpen() })
	api("/api/list/get", func(r req) (any, error) { return listGet(r.Name) })
	api("/api/list/set", func(r req) (any, error) { return nil, listSet(r.Name, r.Text) })
	api("/api/dns", func(req) (any, error) { return getDNS(), nil })
	api("/api/dns/set", func(r req) (any, error) { return nil, setDNS(r.Preset, r.Custom) })
	api("/api/bc/start", func(r req) (any, error) { return nil, bcStart(r.Domains, r.Level) })
	api("/api/bc/stop", func(req) (any, error) { bcStop(); return nil, nil })
	api("/api/bc/status", func(req) (any, error) { return bcStatus(), nil })
	api("/api/bc/apply", func(r req) (any, error) { return bcApply(r.ID, true) })
	api("/api/log", func(req) (any, error) { mu.Lock(); defer mu.Unlock(); return logLines, nil })
	api("/api/open", func(req) (any, error) { return nil, shellOpen(root, "") })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println(err)
		return
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", ln.Addr().(*net.TCPAddr).Port, token)
	fmt.Println(url)
	logf("Zapret GUI запущен: %s", root)
	if readState().TgAuto {
		if err := tgStart(); err != nil {
			logf("Telegram прокси: %v", err)
		}
	}
	start := time.Now()
	go func() {
		for range time.Tick(3 * time.Second) {
			mu.Lock()
			gone := seen && time.Since(lastPing) > 20*time.Second
			never := !seen && time.Since(start) > 90*time.Second
			mu.Unlock()
			if gone || never {
				os.Exit(0)
			}
		}
	}()
	if test {
		http.Serve(ln, nil)
		return
	}
	go http.Serve(ln, nil)
	if runWindow(url) {
		os.Exit(0)
	}
	openUI(url)
	select {}
}

func takeNotice() string {
	bcMu.Lock()
	defer bcMu.Unlock()
	n := bcNotice
	bcNotice = ""
	return n
}
