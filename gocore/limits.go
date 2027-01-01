package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/sip003"
)

// What a configuration may not ask of this process. It comes from a
// subscription - whoever runs that server writes it - and is run by a service
// that is SYSTEM, while sing-box does all it's told: starts the program a Tor
// outbound names, appends its log to any file, empties a folder for a web
// panel, opens \\somebody\share as this computer's account. `sing-box run` by
// hand may; here a configuration reaches no file of its own choosing and runs
// nothing.
//
// The parsed options are looked at, not the JSON: Go takes a key in any letter
// case and some fields in more than one shape, so a check of the text would
// see less than sing-box does. And the walk goes by the fields' names, with
// the ones looked through listed below - a file option a newer sing-box adds
// is refused until somebody looks at it, and TestTextFieldsAreKnown says so.

// fileRule: the text to go on with in place of a field's, or why it can't be.
type fileRule func(text string) (string, error)

// The fields with a rule of their own, by their Go type and name.
var fileRules = map[string]fileRule{
	// What a template carries for a desktop sing-box and nothing here needs:
	// done without, the configuration starts.
	"LogOptions.Output":          noLogFile,
	"ClashAPIOptions.ExternalUI": nothing,
	"DebugOptions.Listen":        nothing, // pprof: the memory, keys and all, to whoever connects
	"CacheFileOptions.Path":      ownCacheFile,
	// The tray's own lists are files in the user's folder.
	"LocalRuleSet.Path":          ruleSetFile,
	"RemoteRuleSet.InitialPath":  ruleSetFile,
	"HostsDNSServerOptions.Path": systemHosts,
	// "cert=C:\..." in the middle of a line.
	"ShadowsocksOutboundOptions.PluginOptions": pluginWithoutFiles,
}

// Named like a file and none.
var notFiles = map[string]bool{
	// A URL's path.
	"HTTPOutboundOptions.Path":         true,
	"RemoteHTTPSDNSServerOptions.Path": true,
	"V2RayHTTPOptions.Path":            true,
	"V2RayHTTPUpgradeOptions.Path":     true,
	"V2RayWebsocketOptions.Path":       true,
	// What a rule looks for.
	"DefaultHeadlessRule.ProcessPath":      true,
	"DefaultHeadlessRule.ProcessPathRegex": true,
	"RawDefaultRule.ProcessPath":           true,
	"RawDefaultRule.ProcessPathRegex":      true,
	"RawDefaultDNSRule.ProcessPath":        true,
	"RawDefaultDNSRule.ProcessPathRegex":   true,
	// Of an older sing-box: this one opens none of them.
	"ClashAPIOptions.CacheFile": true,
	"GeoIPOptions.Path":         true,
	"GeositeOptions.Path":       true,
}

var errNamesFile = errors.New("the service opens no files and runs no programs a configuration names (a key or a certificate goes into it as text)")

// limitConfig is limitOptions for a whole configuration. Its services and
// certificate providers are a server's business - a panel's files by a link, a
// DERP relay, this computer's USB devices for others to use - and have places
// of their own on the disk when none is named: they are left out altogether.
func limitConfig(options *option.Options) (notes []string, err error) {
	if n := len(options.Services); n > 0 {
		options.Services = nil
		notes = append(notes, fmt.Sprintf("the configuration's services are not started (%d): a VPN needs none", n))
	}
	if n := len(options.CertificateProviders); n > 0 {
		options.CertificateProviders = nil
		notes = append(notes, fmt.Sprintf("the configuration's certificate_providers are not started (%d): a VPN needs none", n))
	}
	more, err := limitOptions(options)
	return append(notes, more...), err
}

// limitOptions holds sing-box's parsed `options` (a pointer) to that: puts
// right what can be done without - each told in `notes` - and returns the
// first field that can't, by its place: "outbounds[3].tls.certificate_path: ...".
func limitOptions(options any) (notes []string, err error) {
	l := limiter{}
	err = l.value(reflect.ValueOf(options))
	return l.notes, err
}

// limiter walks the options; `place` is where it stands, put into words only
// when there is something to say of it.
type limiter struct {
	place []step
	notes []string
}

type step struct {
	name  string // "": the index
	index int
}

func (l *limiter) at() string {
	var text strings.Builder
	for _, s := range l.place {
		if s.name == "" {
			fmt.Fprintf(&text, "[%d]", s.index)
			continue
		}
		if text.Len() > 0 {
			text.WriteByte('.')
		}
		text.WriteString(s.name)
	}
	return text.String()
}

func (l *limiter) into(s step, value reflect.Value) error {
	l.place = append(l.place, s)
	err := l.value(value)
	l.place = l.place[:len(l.place)-1]
	return err
}

func (l *limiter) value(value reflect.Value) error {
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !value.IsNil() {
			return l.value(value.Elem())
		}
	case reflect.Slice, reflect.Array:
		switch value.Type().Elem().Kind() {
		case reflect.Struct, reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Array, reflect.Map:
			for i := range value.Len() {
				if err := l.into(step{index: i}, value.Index(i)); err != nil {
					return err
				}
			}
		}
	case reflect.Map:
		for entries := value.MapRange(); entries.Next(); {
			if err := l.into(step{name: fmt.Sprint(entries.Key())}, entries.Value()); err != nil {
				return err
			}
		}
	case reflect.Struct:
		return l.fields(value)
	}
	return nil
}

func (l *limiter) fields(value reflect.Value) error {
	kind := value.Type()
	for i := range kind.NumField() {
		field := kind.Field(i)
		if !field.IsExported() && !field.Anonymous {
			continue
		}
		name := jsonName(field)
		texts := textsOf(value.Field(i))
		var err error
		switch {
		case texts == nil && name == "": // its fields stand in this one's place
			err = l.value(value.Field(i))
		case texts == nil:
			err = l.into(step{name: name}, value.Field(i))
		default:
			if rule := fileRuleOf(kind, field); rule != nil {
				l.place = append(l.place, step{name: name})
				err = l.hold(texts, rule)
				l.place = l.place[:len(l.place)-1]
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (l *limiter) hold(texts []reflect.Value, rule fileRule) error {
	for _, text := range texts {
		was := text.String()
		now, err := rule(was)
		if err != nil {
			return fmt.Errorf("%s: %w", l.at(), err)
		}
		if now == was {
			continue
		}
		if !text.CanSet() { // never so for what sing-box parses; never to be let through
			return fmt.Errorf("%s: %w", l.at(), errNamesFile)
		}
		text.SetString(now)
		if was != "" {
			l.notes = append(l.notes, "the configuration's "+l.at()+" is not used: the service picks its own files")
		}
	}
	return nil
}

// fileRuleOf: what holds `field` of the struct `kind`; nil: nothing does.
func fileRuleOf(kind reflect.Type, field reflect.StructField) fileRule {
	key := kind.Name() + "." + field.Name
	if rule, ok := fileRules[key]; ok {
		return rule
	}
	if notFiles[key] || !soundsLikeFile(jsonName(field)) {
		return nil
	}
	return refused
}

// textsOf: the strings a field holds - itself, or a list's. Nil: it's no text.
func textsOf(value reflect.Value) []reflect.Value {
	switch value.Kind() {
	case reflect.String:
		return []reflect.Value{value}
	case reflect.Pointer:
		if value.Type().Elem().Kind() == reflect.String {
			if value.IsNil() {
				return []reflect.Value{}
			}
			return []reflect.Value{value.Elem()}
		}
	case reflect.Slice, reflect.Array:
		if value.Type().Elem().Kind() == reflect.String {
			texts := make([]reflect.Value, value.Len())
			for i := range texts {
				texts[i] = value.Index(i)
			}
			return texts
		}
	}
	return nil
}

// jsonName is the field's in a configuration; "" for one whose own fields
// stand in the outer's place (embedded, or chosen by "type").
func jsonName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	switch {
	case name == "-", name == "" && field.Anonymous:
		return ""
	case name == "":
		return field.Name
	}
	return name
}

func soundsLikeFile(name string) bool {
	for word := range strings.SplitSeq(strings.ToLower(name), "_") {
		switch strings.TrimSuffix(word, "s") {
		case "path", "file", "filename", "directory", "directorie", "dir", "folder",
			"executable", "exec", "command", "cmd", "script", "program", "binary", "wrapper", "socket":
			return true
		}
	}
	return false
}

func refused(text string) (string, error) {
	if text == "" {
		return "", nil
	}
	return "", errNamesFile
}

func nothing(string) (string, error) { return "", nil }

// noLogFile: the lines reach the tray by the host's callback (log_bridge.go).
// To nowhere, not to stderr: that is where sing-box puts them with no output
// named, and who named a file wanted them off it.
func noLogFile(output string) (string, error) {
	switch output {
	case "", "stderr", "stdout":
		return output, nil
	}
	return os.DevNull, nil
}

// ownCacheFile: where the tray points it too (src/tray/cache_file.h). The
// service's folder is the administrators' (src/service/data_folder.cpp).
func ownCacheFile(path string) (string, error) {
	data := os.Getenv("ProgramData")
	if data == "" {
		return "", errors.New("no place for the cache file (%ProgramData%)")
	}
	own := filepath.Join(data, "Sovereign", "cache.db")
	if strings.EqualFold(filepath.Clean(path), own) {
		return path, nil
	}
	return own, nil
}

// ruleSetFile: read only, and read as a rule-set. By its full path on a disk:
// \\server\share would have the computer's own account sign in at whatever
// server it names, and a path without a beginning counts from System32.
func ruleSetFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	onDisk := len(path) > 3 && (path[0]|0x20 >= 'a' && path[0]|0x20 <= 'z') && path[1] == ':' && (path[2] == '\\' || path[2] == '/')
	switch strings.ToLower(filepath.Ext(path)) {
	case ".srs", ".json":
		if onDisk {
			return path, nil
		}
	}
	return "", errors.New("a rule-set is an .srs or .json file by its full path on this computer's disk")
}

// systemHosts: Windows' own file, the one sing-box reads with no path given.
func systemHosts(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	own := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
	if strings.EqualFold(filepath.Clean(os.ExpandEnv(path)), own) { // expanded as sing-box does
		return path, nil
	}
	return "", errors.New("the service reads no hosts file but Windows' own")
}

func pluginWithoutFiles(options string) (string, error) {
	args, err := sip003.ParsePluginOptions(options)
	if err != nil {
		return options, nil // sing-box refuses it itself, in its own words
	}
	if path, named := args.Get("cert"); named && path != "" {
		return "", errNamesFile
	}
	return options, nil
}

// noSystemFeatures answers sing-box's own question about what it holds too
// dangerous for a service other people's configurations reach: a Tor process,
// programs of OpenConnect's, a shell by Tailscale SSH, the system clock.
type noSystemFeatures struct{}

var _ adapter.SecurityPolicy = noSystemFeatures{}

func (noSystemFeatures) CheckFeature(_ context.Context, feature string) error {
	return fmt.Errorf("%s: not in a service that runs as SYSTEM", feature)
}
