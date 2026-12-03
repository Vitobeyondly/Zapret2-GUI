package main

import (
	"strings"
	"testing"
)

func TestYtWSArgs(t *testing.T) {
	root = ".."
	t.Cleanup(func() { root = ".." })
	for m, want := range map[string]bool{"disabled": false, "ws-fake": true, "ws-disorder": true, "ws-disorder2": true} {
		o, p := ytWSArgs(m)
		if (p != "") != want || (o != "") != want {
			t.Fatal(m, o, p)
		}
	}
	a, err := parseArgs("general")
	if err != nil || strings.Contains(a, "%") || !strings.Contains(a, "GooglevideoWS") || !strings.Contains(a, "wssize-retry.lua") {
		t.Fatal(err, a)
	}
	for _, f := range []string{"TestA", "Test_Beta", "KTS_Riot", "Beeline_Moscow", "general (ALT)", "general (EXP)"} {
		if a, err := parseArgs(f); err != nil || strings.Contains(a, "%Y") {
			t.Fatal(f, err)
		}
	}
}

func TestGenBatRC3(t *testing.T) {
	root = ".."
	g, err := genBat(map[string]string{"google": "wssize:wsize=1:scale=1 --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero"}, nil, nil)
	if err != nil || strings.Contains(g, "%Youtube") || !strings.Contains(g, "wssize_first_retry") || !strings.Contains(g, "wssize-retry.lua") {
		t.Fatal(err, g[:300])
	}
}
