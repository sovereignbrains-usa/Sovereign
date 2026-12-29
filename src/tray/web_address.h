#pragma once

#include <expected>
#include <string>
#include <string_view>

// Web addresses as the fetches (fetch.h) and the box's rules both have to
// understand them: a subscription's host is asked for through the VPN by a rule
// that names it (routing.h HostsRule), so the name in the rule has to be the
// very one that goes over the wire. Pure, unit-tested (web_address_test.cpp).

namespace sovereign::tray {

// A host by the one name it has in a rule and on the wire: lowercase, a name in
// letters of its own ("подписка.рф") as its xn-- form - WinHTTP asks for that one -
// no brackets round an IPv6 address, no dot at the end. Empty when it's no
// host a rule could name.
std::string HostName(std::wstring_view host);

// `text` with its hosts in letters, as people type them: "xn--80a1acny.xn--p1ai" - "почта.рф". For the eye only:
// a rule and the wire keep the xn-- form. A name under a zone in Latin letters stays as it is - "xn--pple-43d.com"
// in letters looks like apple.com, which is what it was registered for.
std::string ReadableHosts(std::string_view text);

// HostName of a URL's host: no port, no user info, no path. Empty if there's none.
std::string UrlHostName(std::wstring_view url);

// An IPv4 address: four numbers up to 255, no leading zeros (Windows reads
// those as octal, Go's netip takes none); an IPv6 one, without brackets.
bool IsIpv4(std::string_view text);
bool IsIpv6(std::string_view text);

// UTF-8 text as Windows takes it.
std::wstring WideText(std::string_view utf8);

// The address without its "#...": that part is the browser's own (a link's
// name), and WinHTTP sent it along as a piece of the path.
std::wstring_view WithoutFragment(std::wstring_view url);

// Where a redirect's Location leads from `from` (an https address): a whole
// address, or one relative to it. Only https comes out - a Location that leads
// anywhere else, or nowhere, is an error for the user.
std::expected<std::wstring, std::string> RedirectTarget(std::wstring_view from, std::string_view location);

}  // namespace sovereign::tray
