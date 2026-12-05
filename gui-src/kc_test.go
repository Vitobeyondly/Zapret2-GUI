package main

import "testing"

func TestKnownCands(t *testing.T) {
	root = ".."
	k := knownCands()
	if len(k) < 12 {
		t.Fatal(len(k))
	}
	for _, c := range k {
		t.Log(c.Name)
	}
}

func TestParseAllBats(t *testing.T) {
	root = ".."
	for _, n := range []string{"TestA", "TestA_Beta", "Test_Beta", "Beeline_Moscow", "general"} {
		a, err := parseArgs(n)
		if err != nil {
			t.Fatal(n, err)
		}
		t.Log(n, len(a))
	}
}

func TestKnownExtra(t *testing.T) {
	root = ".."
	for _, k := range []string{"http", "quic"} {
		c := knownChains(k)
		if len(c) < 3 {
			t.Fatal(k, len(c))
		}
		t.Log(k, len(c), c[0].Name)
	}
}
