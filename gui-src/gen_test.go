package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenBat(t *testing.T) {
	g, _ := os.ReadFile("../general.bat")
	root = t.TempDir()
	os.WriteFile(filepath.Join(root, "general.bat"), g, 0644)
	d := map[string]string{
		"google":  "--lua-desync=fake:blob=tls_sochi_park:tcp_ts=-600000:repeats=5 --lua-desync=hostfakesplit:host=mail.ru:tcp_ts=-600000",
		"discord": "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google",
		"general": "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6 --lua-desync=multidisorder:pos=midsld",
	}
	out, err := genBat(d, []string{"fake:blob=fake_default_http:tcp_md5"}, []string{"fake:blob=quic_rutube:repeats=5", "quic_upgrade"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"--template=i", "--name=\"Youtube\"", "tls_sochi_park", "seqovl=681", "hostlist-exclude", "--lua-desync=quic_upgrade", "fake_default_http:tcp_md5", "ACTIVE_GAME"} {
		if !strings.Contains(out, s) {
			t.Fatal("нет", s)
		}
	}
	if strings.Contains(out, "quic_google:repeats=6") {
		t.Fatal("QUIC не заменён")
	}
	os.WriteFile(filepath.Join(root, "BC2_Auto.bat"), []byte(strings.ReplaceAll(out, "\n", "\r\n")), 0644)
	a, err := parseArgs("BC2_Auto")
	if err != nil || len(a) < 100 {
		t.Fatal(err, len(a))
	}
}

func TestGenBatWS(t *testing.T) {
	g, _ := os.ReadFile("../general.bat")
	root = t.TempDir()
	os.WriteFile(filepath.Join(root, "general.bat"), g, 0644)
	w := "--lua-desync=wssize:wsize=1:scale=1 --lua-desync=fake:blob=zero4:tcp_seq=-10000:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero"
	out, err := genBat(map[string]string{"google": w, "discord": "--lua-desync=multidisorder:pos=midsld", "general": "--lua-desync=multidisorder:pos=midsld"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"--name=\"Googlevideo\"", "wssize_compensate", "wssize-compensate.lua", "--wf-tcp-empty=1", "blob=zero4:0x"} {
		if !strings.Contains(out, s) {
			t.Fatal("нет", s)
		}
	}
	os.WriteFile(filepath.Join(root, "BC2_Auto.bat"), []byte(strings.ReplaceAll(out, "\n", "\r\n")), 0644)
	if _, err := parseArgs("BC2_Auto"); err != nil {
		t.Fatal(err)
	}
	if a := winwsArgs("a.com", strings.Split(strings.ReplaceAll(w, "--lua-desync=", ""), " ")); len(a) < 10 {
		t.Fatal(a)
	}
}
