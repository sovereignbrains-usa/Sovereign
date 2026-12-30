package main

import (
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// A local rule-set in source format - the tray's AdGuard list, ~4 MB of
// JSON - costs sing-box ~1 s to read on every start; a binary one ~0.1 s
// (measured 09.10.2026, sing-box 1.14.2). So each is compiled once, the way
// `sing-box rule-set compile` does, into the service's own folder
// (%ProgramData%\Sovereign\rules - not the source's: a SYSTEM process writes
// nowhere a user picks), named by the source's path, size and time; the box
// reads that. A newer source is compiled at the next start. Anything failing
// leaves the entry as it was: the box reads the source, slower.
func compileSourceRuleSets(options *option.Options) {
	if options.Route == nil {
		return
	}
	data := os.Getenv("ProgramData")
	if data == "" {
		return // as smartStorePath: nowhere of its own, and not wherever the process happens to be
	}
	dir := filepath.Join(data, "Sovereign", "rules")
	keep := map[string]bool{}
	for i := range options.Route.RuleSet {
		set := &options.Route.RuleSet[i]
		local := set.Type == constant.RuleSetTypeLocal || set.Type == ""
		if !local || set.Format != constant.RuleSetFormatSource {
			continue
		}
		compiled, err := compiledRuleSet(dir, set.LocalOptions.Path)
		if err != nil {
			continue
		}
		set.Format = constant.RuleSetFormatBinary
		set.LocalOptions.Path = compiled
		keep[filepath.Base(compiled)] = true
	}
	// The ones of sources since changed, or gone; and what a run cut short
	// (a blue screen in the middle of a write) left half-made.
	if entries, err := os.ReadDir(dir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			left := strings.HasSuffix(name, ".srs"+partialSuffix) || strings.HasSuffix(name, ".srs.partial") // up to 0.6.105
			if left || (strings.HasSuffix(name, ".srs") && !keep[name]) {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}
}

// compiledRuleSet: the binary of the source rule-set at `source`, in `dir` -
// made now unless it's there already, and whole.
func compiledRuleSet(dir, source string) (string, error) {
	info, err := os.Stat(source)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", source, info.Size(), info.ModTime().UnixNano())))
	target := filepath.Join(dir, hex.EncodeToString(sum[:8])+".srs")
	if intactRuleSet(target) {
		return target, nil
	}
	content, err := os.ReadFile(source)
	if err != nil {
		return "", err
	}
	plain, err := singjson.UnmarshalExtended[option.PlainRuleSetCompat](content)
	if err != nil {
		return "", err
	}
	if err := replaceFile(target, func(out io.Writer) error { return srs.Write(out, plain.Options, plain.Version) }); err != nil {
		return "", err
	}
	return target, nil
}

// intactRuleSet: the compiled rule-set at `path` is one the box will read. A
// damaged one failed the start of the box - and every start after it, the
// name being the same while the source is. The stream is read to its end: only
// there is its checksum, and the box itself stops short of it, taking wrong
// bytes for rules. ~20 ms for the AdGuard list.
func intactRuleSet(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var head [4]byte
	if _, err := io.ReadFull(file, head[:]); err != nil || [3]byte(head[:3]) != srs.MagicBytes || head[3] > constant.RuleSetVersionCurrent {
		return false
	}
	stream, err := zlib.NewReader(file)
	if err != nil {
		return false
	}
	defer stream.Close()
	_, err = io.Copy(io.Discard, stream)
	return err == nil
}
