package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// A source rule-set compiled once: the binary reads back to the same rules,
// and a second ask finds it made.
func TestCompiledRuleSet(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "sov-ads-adguard.json")
	text := `{"version":3,"rules":[{"type":"logical","mode":"and","rules":[` +
		`{"domain_suffix":["ads.example.com","tracker.net"]},{"domain_suffix":["ok.ads.example.com"],"invert":true}]}]}`
	if err := os.WriteFile(source, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, "cache")
	compiled, err := compiledRuleSet(cache, source)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	file, err := os.Open(compiled)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	read, err := srs.Read(file, false)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(read.Options.Rules) != 1 || read.Options.Rules[0].LogicalOptions.Mode != "and" {
		t.Fatalf("rules: %+v", read.Options.Rules)
	}
	stat, _ := os.Stat(compiled)
	again, err := compiledRuleSet(cache, source)
	if err != nil || again != compiled {
		t.Fatalf("again: %q %v", again, err)
	}
	if stat2, _ := os.Stat(again); !stat2.ModTime().Equal(stat.ModTime()) {
		t.Fatal("made twice")
	}
	if _, err := compiledRuleSet(cache, filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("a missing source compiled")
	}
}

// A blue screen or a failing disk in the compiled one: made again, not given
// to the box, which wouldn't start with it - nor at any start after.
func TestDamagedRuleSetIsMadeAgain(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "sov-ads-adguard.json")
	text := `{"version":3,"rules":[{"domain_suffix":["ads.example.com","tracker.net","banner.example.org"]}]}`
	if err := os.WriteFile(source, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ProgramData", dir)
	rules := filepath.Join(dir, "Sovereign", "rules")
	compiled, err := compiledRuleSet(rules, source)
	if err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(compiled)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), whole...)
	flipped[len(flipped)-6] ^= 0x55
	for name, content := range map[string][]byte{
		"empty": {}, "cut short": whole[:len(whole)/2], "no checksum": whole[:len(whole)-4], "a byte wrong": flipped,
		"zeros": make([]byte, len(whole)), "of a later format": append([]byte{'S', 'R', 'S', 0xff}, whole[4:]...),
	} {
		if err := os.WriteFile(compiled, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if intactRuleSet(compiled) {
			t.Errorf("%s: taken for whole", name)
		}
		if again, err := compiledRuleSet(rules, source); err != nil || again != compiled || !intactRuleSet(again) {
			t.Errorf("%s: not made again: %q %v", name, again, err)
		}
	}

	// What is left of runs cut short and of sources since changed goes.
	left := []string{"0011223344556677.srs", "0011223344556677.srs.part", "8899aabbccddeeff.srs.partial"}
	for _, name := range left {
		if err := os.WriteFile(filepath.Join(rules, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options := option.Options{Route: &option.RouteOptions{RuleSet: []option.RuleSet{{
		Type: constant.RuleSetTypeLocal, Tag: []string{"ads"}, Format: constant.RuleSetFormatSource,
		LocalOptions: option.LocalRuleSet{Path: source},
	}}}}
	compileSourceRuleSets(&options)
	if set := options.Route.RuleSet[0]; set.Format != constant.RuleSetFormatBinary || set.LocalOptions.Path != compiled {
		t.Fatalf("the box is given %+v", set)
	}
	entries, err := os.ReadDir(rules)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(compiled) {
		t.Fatalf("left in the folder: %v %v", entries, err)
	}
}
