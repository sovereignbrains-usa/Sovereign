package main

import (
	"encoding/json"
	"errors"
	"strings"
	"syscall"
	"testing"

	E "github.com/sagernet/sing/common/exceptions"
)

// The error of a refused WireGuard endpoint, made as sing-box makes it: neither
// key leaves the core, the reason does.
func TestWithoutKeys(t *testing.T) {
	const private = "a8dac1d8a70a751f0f699fb14ba1cff7b79cf4fbd8f09f44c6e6a90d0369604f"
	const shared = "b8dac1d8a70a751f0f699fb14ba1cff7b79cf4fbd8f09f44c6e6a90d0369604e"
	conf := "private_key=" + private + "\nlisten_port=0" +
		"\npublic_key=c8dac1d8a70a751f0f699fb14ba1cff7b79cf4fbd8f09f44c6e6a90d0369604d" +
		"\nendpoint=[2001:db8::1]:51820\npreshared_key=" + shared +
		"\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25"
	refused := E.Cause(errors.New("IPC error -22: failed to set allowed ip: bad"), "setup wireguard: \n", conf)
	message := "start box: start endpoint/wireguard[warp]: " + refused.Error()

	if got, want := withoutKeys(message),
		"start box: start endpoint/wireguard[warp]: setup wireguard: IPC error -22: failed to set allowed ip: bad"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	quoted, err := json.Marshal(map[string]string{"error": message})
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]string
	if err = json.Unmarshal([]byte(withoutKeys(string(quoted))), &back); err != nil {
		t.Fatalf("no JSON any more: %v", err)
	}
	if strings.Contains(back["error"], private) || strings.Contains(back["error"], shared) ||
		!strings.HasSuffix(back["error"], "IPC error -22: failed to set allowed ip: bad") {
		t.Errorf("in JSON: %q", back["error"])
	}
	if got := withoutKeys("bad line: private_key=" + private + " and preshared_key=" + shared); got !=
		"bad line: private_key=<key> and preshared_key=<key>" {
		t.Errorf("by its name: %q", got)
	}
	for _, same := range []string{"", "outbound/vless[a]: i/o timeout", "missing public_key=", "setup wireguard: no peers"} {
		if got := withoutKeys(same); got != same {
			t.Errorf("changed: %q -> %q", same, got)
		}
	}
}

// A Windows that has its errors in Russian only.
func TestEnglishErrors(t *testing.T) {
	russian := map[syscall.Errno]string{
		10061: "Подключение не установлено, т.к. конечный компьютер отверг запрос на подключение.",
		10054: "Удаленный хост принудительно разорвал существующее подключение.",
		10022: "Арг.", // too short to be looked for
	}
	replacer := errorsReplacer(func(code syscall.Errno) string {
		if text := russian[code]; text != "" {
			return text
		}
		return englishErrno[code]
	})
	if replacer == nil {
		t.Fatal("nothing to replace")
	}
	in := "dial tcp 192.0.2.1:443: connectex: " + russian[10061] + " | " + russian[10054] + " | Арг."
	want := "dial tcp 192.0.2.1:443: connectex: No connection could be made because the target machine actively refused it. | " +
		"An existing connection was forcibly closed by the remote host. | Арг."
	if got := replacer.Replace(in); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if errorsReplacer(func(code syscall.Errno) string { return englishErrno[code] }) != nil {
		t.Error("English texts are replaced with themselves")
	}
	// Whatever this Windows speaks, the host is told in English.
	for code, english := range englishErrno {
		if got := englishErrors("connect: " + code.Error()); got != "connect: "+english {
			t.Errorf("%d: %q", code, got)
		}
	}
}
