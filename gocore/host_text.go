package main

import "C"

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// hostText: a text as it leaves the core for the host. From there it goes into
// the log, into files on the user's disk and into the reports they send, so a
// key has no place in it (withoutKeys), and the host's reading of it knows the
// English texts of the system's errors only (englishErrors).
func hostText(text string) string {
	return englishErrors(withoutKeys(text))
}

// hostString is C.CString of a text for the host: an answer that may carry an
// error of sing-box's.
func hostString(text string) *C.char {
	return C.CString(hostText(text))
}

// A WireGuard endpoint that its device refuses is reported with the device's
// whole configuration, the private key in its first line, and the reason after
// it: "setup wireguard: \nprivate_key=...\nlisten_port=0\n...: IPC error -22"
// (transport/wireguard/endpoint.go). The configuration is cut, the reason
// stays; a key met anywhere else is cut by its name. In an answer that is JSON
// the line breaks are "\n" in two characters.
var (
	wireguardSetup = regexp.MustCompile(`setup wireguard: (?:(?:\n|\\n)[a-z0-9_]+=[^\s\\]*?)+: `)
	wireguardKey   = regexp.MustCompile(`\b(private_key|preshared_key)=[0-9A-Za-z+/=_-]+`)
)

func withoutKeys(text string) string {
	if !strings.Contains(text, "_key=") {
		return text
	}
	text = wireguardSetup.ReplaceAllString(text, "setup wireguard: ")
	return wireguardKey.ReplaceAllString(text, "$1=<key>")
}

// What Windows says of the errors a connection ends with, in English. Go asks
// for the English text first and takes the system's own language when there is
// none (syscall.Errno.Error): on a Windows installed in Russian alone it is
// Russian, and neither the log's events nor the report to a provider would
// know a refused connection from a silent one.
var englishErrno = map[syscall.Errno]string{
	5:     "Access is denied.",
	32:    "The process cannot access the file because it is being used by another process.",
	64:    "The specified network name is no longer available.",
	121:   "The semaphore timeout period has expired.",
	995:   "The I/O operation has been aborted because of either a thread exit or an application request.",
	1168:  "Element not found.",
	1225:  "The remote computer refused the network connection.",
	1231:  "The network location cannot be reached. For information about network troubleshooting, see Windows Help.",
	1236:  "The network connection was aborted by the local system.",
	10013: "An attempt was made to access a socket in a way forbidden by its access permissions.",
	10022: "An invalid argument was supplied.",
	10048: "Only one usage of each socket address (protocol/network address/port) is normally permitted.",
	10049: "The requested address is not valid in its context.",
	10050: "A socket operation encountered a dead network.",
	10051: "A socket operation was attempted to an unreachable network.",
	10052: "The connection has been broken due to keep-alive activity detecting a failure while the operation was in progress.",
	10053: "An established connection was aborted by the software in your host machine.",
	10054: "An existing connection was forcibly closed by the remote host.",
	10055: "An operation on a socket could not be performed because the system lacked sufficient buffer space or because a queue was full.",
	10060: "A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond.",
	10061: "No connection could be made because the target machine actively refused it.",
	10064: "A socket operation failed because the destination host was down.",
	10065: "A socket operation was attempted to an unreachable host.",
	11001: "No such host is known.",
	11002: "This is usually a temporary error during hostname resolution and means that the local server did not receive a response from an authoritative server.",
	11004: "The requested name is valid, but no data of the requested type was found.",
}

// errorsReplacer turns the system's texts, as `said` gives them, into the
// English ones; nil when they are English already.
func errorsReplacer(said func(syscall.Errno) string) *strings.Replacer {
	type pair struct{ local, english string }
	var pairs []pair
	for code, english := range englishErrno {
		// Shorter than this it could be met in a text that is no error at all.
		if local := said(code); local != english && len(local) >= 8 {
			pairs = append(pairs, pair{local, english})
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	// At one place the first of the pairs wins: the longest goes first.
	slices.SortFunc(pairs, func(a, b pair) int {
		return cmp.Or(cmp.Compare(len(b.local), len(a.local)), cmp.Compare(a.local, b.local))
	})
	args := make([]string, 0, 2*len(pairs))
	for _, p := range pairs {
		args = append(args, p.local, p.english)
	}
	return strings.NewReplacer(args...)
}

var systemErrors = sync.OnceValue(func() *strings.Replacer {
	return errorsReplacer(func(code syscall.Errno) string { return code.Error() })
})

func englishErrors(text string) string {
	if replacer := systemErrors(); replacer != nil {
		return replacer.Replace(text)
	}
	return text
}
