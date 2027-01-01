package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// eachTextField: every text field a configuration can reach, of sing-box's
// options and of each registered type's.
func eachTextField(t *testing.T, found func(kind reflect.Type, field reflect.StructField)) {
	t.Helper()
	ctx := coreContext(context.Background())
	seen := map[reflect.Type]bool{}
	var walk func(kind reflect.Type)
	walk = func(kind reflect.Type) {
		switch kind.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(kind.Elem())
			return
		case reflect.Struct:
		default:
			return
		}
		if seen[kind] {
			return
		}
		seen[kind] = true
		for i := range kind.NumField() {
			field := kind.Field(i)
			if !field.IsExported() && !field.Anonymous {
				continue
			}
			inner := field.Type
			for inner.Kind() == reflect.Pointer || inner.Kind() == reflect.Slice || inner.Kind() == reflect.Map {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.String {
				found(kind, field)
			}
			walk(field.Type)
		}
	}
	walk(reflect.TypeFor[option.Options]())
	add := func(registry any, create func(string) (any, bool)) {
		types, ok := registry.(interface{ OptionTypes() []string })
		if !ok {
			t.Fatalf("%T doesn't list its types", registry)
		}
		for _, kind := range types.OptionTypes() {
			if options, ok := create(kind); ok {
				walk(reflect.TypeOf(options))
			}
		}
	}
	inbounds := service.FromContext[option.InboundOptionsRegistry](ctx)
	add(inbounds, inbounds.CreateOptions)
	outbounds := service.FromContext[option.OutboundOptionsRegistry](ctx)
	add(outbounds, outbounds.CreateOptions)
	endpoints := service.FromContext[option.EndpointOptionsRegistry](ctx)
	add(endpoints, endpoints.CreateOptions)
	transports := service.FromContext[option.DNSTransportOptionsRegistry](ctx)
	add(transports, transports.CreateOptions)
	services := service.FromContext[option.ServiceOptionsRegistry](ctx)
	add(services, services.CreateOptions)
	providers := service.FromContext[option.CertificateProviderOptionsRegistry](ctx)
	add(providers, providers.CreateOptions)
}

// testdata/text_fields.txt holds every text field of sing-box's options with
// what limits.go does to it. A difference after an update of sing-box is a
// field somebody has to look at: does it name a file or a program? If it does
// and its line says "free", it goes into fileRules; if it doesn't and its line
// says "refused", into notFiles. Then the line goes into the list.
func TestTextFieldsAreKnown(t *testing.T) {
	var now []string
	seen := map[string]bool{}
	eachTextField(t, func(kind reflect.Type, field reflect.StructField) {
		key := kind.Name() + "." + field.Name
		if seen[key] {
			return
		}
		seen[key] = true
		what := "free"
		if _, own := fileRules[key]; own {
			what = "rule"
		} else if fileRuleOf(kind, field) != nil {
			what = "refused"
		}
		now = append(now, what+" "+key)
	})
	for key := range fileRules {
		if !seen[key] {
			t.Errorf("fileRules: sing-box has no %s any more", key)
		}
	}
	for key := range notFiles {
		if !seen[key] {
			t.Errorf("notFiles: sing-box has no %s any more", key)
		}
	}
	text, err := os.ReadFile(filepath.Join("testdata", "text_fields.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var known []string
	for line := range strings.Lines(string(text)) {
		if line = strings.TrimSpace(line); line != "" {
			known = append(known, line)
		}
	}
	slices.Sort(now)
	for _, line := range now {
		if !slices.Contains(known, line) {
			t.Errorf("not in the list: %s", line)
		}
	}
	for _, line := range known {
		if !slices.Contains(now, line) {
			t.Errorf("only in the list: %s", line)
		}
	}
}

func limited(t *testing.T, config string) (option.Options, []string, error) {
	t.Helper()
	var options option.Options
	if err := singjson.UnmarshalContext(coreContext(context.Background()), []byte(config), &options); err != nil {
		t.Fatalf("%v: %s", err, config)
	}
	notes, err := limitConfig(&options)
	return options, notes, err
}

func TestConfigNamesNoFiles(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	vless := func(tls string) string {
		return `{"outbounds": [{"type": "direct"}, {"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u", "tls": {"enabled": true, ` + tls + `}}]}`
	}
	ruleSet := func(path string) string {
		return fmt.Sprintf(`{"route": {"rule_set": [{"type": "local", "tag": "a", "format": "binary", "path": %q}]}}`, path)
	}
	for _, c := range []struct{ config, place string }{
		{`{"outbounds": [{"type": "tor", "executable_path": "C:\\a.exe"}]}`, "outbounds[0].executable_path"},
		// Go takes a key in any letter case: so does this.
		{`{"outbounds": [{"type": "tor", "Executable_Path": "C:\\a.exe"}]}`, "outbounds[0].executable_path"},
		{`{"outbounds": [{"type": "ssh", "server": "a", "private_key_path": "C:\\id"}]}`, "outbounds[0].private_key_path"},
		{vless(`"certificate_path": "\\\\evil\\share\\a.pem"`), "outbounds[1].tls.certificate_path"},
		{vless(`"client_certificate_path": "C:\\a.pem"`), "outbounds[1].tls.client_certificate_path"},
		{vless(`"ech": {"enabled": true, "config_path": "C:\\a.pem"}`), "outbounds[1].tls.ech.config_path"},
		{`{"outbounds": [{"type": "shadowsocks", "server": "a", "method": "none", "plugin": "v2ray-plugin", "plugin_opts": "tls;host=a;cert=C:\\a.pem"}]}`, "outbounds[0].plugin_opts"},
		{`{"endpoints": [{"type": "tailscale", "state_directory": "C:\\Windows"}]}`, "endpoints[0].state_directory"},
		{`{"endpoints": [{"type": "openconnect", "server": "a", "csd": {"wrapper_path": "C:\\a.exe"}}]}`, "endpoints[0].csd.wrapper_path"},
		{`{"inbounds": [{"type": "trojan", "tls": {"enabled": true, "key_path": "C:\\a.key"}}]}`, "inbounds[0].tls.key_path"},
		// A field of more than one shape: a folder by a URL.
		{`{"inbounds": [{"type": "hysteria2", "masquerade": "file:///C:/Users"}]}`, "inbounds[0].masquerade.directory"},
		{`{"certificate": {"certificate_path": ["C:\\a.pem"]}}`, "certificate.certificate_path"},
		{`{"certificate": {"certificate_directory_path": "C:\\certs"}}`, "certificate.certificate_directory_path"},
		{`{"dns": {"servers": [{"type": "tls", "server": "1.1.1.1", "tls": {"certificate_path": "C:\\a.pem"}}]}}`, "dns.servers[0].tls.certificate_path"},
		{`{"dns": {"servers": [{"type": "hosts", "path": "C:\\Users\\a\\secret.txt"}]}}`, "dns.servers[0].path"},
		{`{"http_clients": [{"tag": "a", "tls": {"enabled": true, "certificate_path": "C:\\a.pem"}}]}`, "http_clients[0].tls.certificate_path"},
		{ruleSet(`\\evil\share\a.srs`), "route.rule_set[0].path"},
		{ruleSet(`//evil/share/a.srs`), "route.rule_set[0].path"},
		{ruleSet(`\\?\UNC\evil\share\a.srs`), "route.rule_set[0].path"},
		{ruleSet(`a.srs`), "route.rule_set[0].path"},
		{ruleSet(`C:a.srs`), "route.rule_set[0].path"},
		{ruleSet(`C:\Users\a\secret.txt`), "route.rule_set[0].path"},
	} {
		_, _, err := limited(t, c.config)
		if err == nil {
			t.Errorf("let through: %s", c.config)
		} else if !strings.HasPrefix(err.Error(), c.place+": ") {
			t.Errorf("%q is not about %s", err, c.place)
		}
	}
}

// What a desktop's template carries is done without, and told of.
func TestHarmlessOptionsAreSetAside(t *testing.T) {
	data := t.TempDir()
	t.Setenv("ProgramData", data)
	options, notes, err := limited(t, `{
		"log": {"Output": "C:\\Windows\\a.log", "level": "warn"},
		"services": [{"type": "derp", "config_path": "C:\\derp.key"}],
		"certificate_providers": [{"type": "acme", "tag": "a", "domain": "a.example", "data_directory": "C:\\acme"}],
		"experimental": {
			"cache_file": {"enabled": true, "path": "C:\\Windows\\cache.db"},
			"clash_api": {"external_controller": "127.0.0.1:9090", "external_ui": "C:\\Windows"},
			"debug": {"listen": "0.0.0.0:6060"}
		}}`)
	if err != nil {
		t.Fatal(err)
	}
	if options.Log.Output != os.DevNull || options.Log.Level != "warn" {
		t.Errorf("log: %+v", options.Log)
	}
	if options.Services != nil || options.CertificateProviders != nil {
		t.Error("a service or a certificate provider is left")
	}
	if own := filepath.Join(data, "Sovereign", "cache.db"); options.Experimental.CacheFile.Path != own {
		t.Errorf("the cache is at %s, not %s", options.Experimental.CacheFile.Path, own)
	}
	if clash := options.Experimental.ClashAPI; clash.ExternalUI != "" || clash.ExternalController != "127.0.0.1:9090" {
		t.Errorf("clash_api: %+v", clash)
	}
	if options.Experimental.Debug.Listen != "" {
		t.Error("pprof listens")
	}
	for _, name := range []string{"services", "certificate_providers", "log.output", "experimental.cache_file.path", "experimental.clash_api.external_ui", "experimental.debug.listen"} {
		if !slices.ContainsFunc(notes, func(note string) bool { return strings.Contains(note, "configuration's "+name+" ") }) {
			t.Errorf("nothing said of %s: %q", name, notes)
		}
	}
}

// The tray's own configuration goes through as it is, without a word.
func TestTheTraysConfigIsLeftAlone(t *testing.T) {
	data := t.TempDir()
	t.Setenv("ProgramData", data)
	cache, _ := json.Marshal(filepath.Join(data, "sovereign", "cache.db")) // in any letter case
	config := `{
		"log": {"level": "info", "timestamp": true},
		"dns": {"servers": [
			{"type": "https", "tag": "doh", "server": "1.1.1.1", "path": "/dns-query", "headers": {"Host": "a.example"}},
			{"type": "hosts", "tag": "hosts", "path": "${SystemRoot}\\System32\\drivers\\etc\\hosts"},
			{"type": "local", "tag": "home"}],
			"rules": [{"process_path": ["C:\\a\\b.exe"], "server": "home"}]},
		"inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true}],
		"endpoints": [{"type": "wireguard", "tag": "warp", "address": ["10.0.0.2/32"], "private_key": "k",
			"peers": [{"address": "a.example", "port": 2408, "public_key": "p", "allowed_ips": ["0.0.0.0/0"]}]}],
		"outbounds": [
			{"type": "vless", "tag": "ws", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls": {"enabled": true, "certificate": ["-----BEGIN CERTIFICATE-----"]},
				"transport": {"type": "ws", "path": "/a/b.json"}},
			{"type": "vless", "tag": "h2", "server": "a.example", "server_port": 443, "uuid": "u",
				"transport": {"type": "http", "path": "\\\\a"}},
			{"type": "shadowsocks", "tag": "ss", "server": "a.example", "server_port": 443, "method": "none", "password": "p",
				"plugin": "v2ray-plugin", "plugin_opts": "tls;host=a.example;path=/a"},
			{"type": "sov-smart", "tag": "smart", "outbounds": ["ws", "h2"]},
			{"type": "direct", "tag": "direct"}],
		"route": {
			"rules": [{"process_path_regex": ["^C:\\\\a"], "outbound": "direct"}, {"rule_set": ["a", "b"], "outbound": "direct"}],
			"rule_set": [
				{"type": "local", "tag": "a", "format": "binary", "path": "C:\\Users\\a b\\AppData\\Local\\Sovereign\\rules\\a.srs"},
				{"type": "local", "tag": "b", "format": "source", "path": "d:/rules/b.JSON"},
				{"type": "remote", "tag": "c", "format": "binary", "url": "https://a.example/c.srs"}]},
		"experimental": {"cache_file": {"enabled": true, "path": ` + string(cache) + `}}}`
	ctx := coreContext(context.Background())
	var parsed option.Options
	if err := singjson.UnmarshalContext(ctx, []byte(config), &parsed); err != nil {
		t.Fatal(err)
	}
	before, err := singjson.MarshalContext(ctx, parsed)
	if err != nil {
		t.Fatal(err)
	}
	options, notes, err := limited(t, config)
	if err != nil || len(notes) != 0 {
		t.Fatalf("%v, %q", err, notes)
	}
	after, err := singjson.MarshalContext(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("changed:\n%s\n%s", before, after)
	}
}

// What sing-box itself asks a policy about gets a no, with no file named at all.
func TestNoSystemFeatures(t *testing.T) {
	for what, config := range map[string]string{
		"Tor outbound":         `{"outbounds": [{"type": "tor", "tag": "t"}]}`,
		"Tailscale":            `{"endpoints": [{"type": "tailscale", "tag": "t", "ssh_server": true}]}`,
		"NTP":                  `{"ntp": {"enabled": true, "server": "127.0.0.1", "write_to_system": true}}`,
		"initialize outbound[": `{"outbounds": [{"type": "direct"}, {"type": "tor", "tag": "t"}]}`, // the tray leaves out that server by it
	} {
		ctx := coreContext(context.Background())
		var options option.Options
		if err := singjson.UnmarshalContext(ctx, []byte(config), &options); err != nil {
			t.Fatal(err)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		if err == nil {
			instance.Close()
			t.Errorf("%s: allowed", what)
		} else if !strings.Contains(err.Error(), what) || !strings.Contains(err.Error(), "runs as SYSTEM") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// The start itself holds a configuration to it, and so does the time of a DNS server.
func TestStartIsLimited(t *testing.T) {
	noDisk(t)
	said := startCore([]byte(`{"outbounds": [{"type": "direct"}, {"type": "ssh", "server": "a", "private_key_path": "C:\\id"}]}`))
	if !strings.HasPrefix(said, "parse config: outbounds[1].private_key_path: ") {
		t.Fatalf("the start: %q", said)
	}
	journal := filepath.Join(t.TempDir(), "box.log")
	config, _ := json.Marshal(map[string]any{"log": map[string]any{"level": "trace", "output": journal}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}})
	if said := startCore(config); said != "" {
		t.Fatal(said)
	}
	if said := stopCore(); said != "" {
		t.Fatal(said)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("the log file is there: %v", err)
	}
	_, err := dnsTimeOf(coreContext(context.Background()), []byte(`{"type": "tls", "server": "127.0.0.1", "tls": {"certificate_path": "C:\\a.pem"}}`))
	if err == nil || !strings.HasPrefix(err.Error(), "parse server: tls.certificate_path: ") {
		t.Fatalf("the DNS server: %v", err)
	}
}
