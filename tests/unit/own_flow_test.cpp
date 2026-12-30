// "Свой сервер" step by step (own_flow.h): what the look's lines mean, the server's key, ssh -v's
// story of the keys, the plan and the line that runs it, the install script's lines, the page.

#include <algorithm>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "own_flow.h"

namespace {

using namespace sovereign::tray;

// A fresh Debian 13 VPS as the look script says it.
constexpr std::string_view kFresh =
    "@@look 1\nos=debian\nver=13\npretty=Debian GNU/Linux 13 (trixie)\narch=x86_64\nuid=0\n"
    "kernel=6.12.57+deb13-amd64\ncpus=1\nmem=1967\ndisk=24310\nlisten=t 22 sshd\nlisten=u 68 dhclient\n"
    "sshports=22\nufw=none\ncc=cubic\nupgrades=14\n@@look end\n";

constexpr std::string_view kEd25519 = "AAAAC3NzaC1lZDI1NTE5AAAAIJ0fQ3n5Wm2xVb8cK1tYp4rE7uD6sA9gF2hL3jZ0kN5q";

OwnServer Server() {
  OwnServer s;
  s.host = "203.0.113.7";
  return s;
}

// A choice or a step by its key; one that isn't there is the test's failure (main reports it).
OwnChoice& Choice(std::vector<OwnChoice>& choices, std::string_view key) {
  const auto it = std::find_if(choices.begin(), choices.end(), [key](const OwnChoice& c) { return c.key == key; });
  if (it == choices.end()) {
    throw std::out_of_range("no choice " + std::string(key));
  }
  return *it;
}

const OwnChoice& Choice(const std::vector<OwnChoice>& choices, std::string_view key) {
  const auto it = std::find_if(choices.begin(), choices.end(), [key](const OwnChoice& c) { return c.key == key; });
  if (it == choices.end()) {
    throw std::out_of_range("no choice " + std::string(key));
  }
  return *it;
}

const OwnStep& Step(const OwnFlow& flow, std::string_view key) {
  const auto it = std::find_if(flow.steps.begin(), flow.steps.end(), [key](const OwnStep& s) { return s.key == key; });
  if (it == flow.steps.end()) {
    throw std::out_of_range("no step " + std::string(key));
  }
  return *it;
}

bool HasStep(const std::vector<OwnStep>& steps, std::string_view key) {
  return std::any_of(steps.begin(), steps.end(), [key](const OwnStep& s) { return s.key == key; });
}

std::vector<std::string> Keys(const std::vector<OwnStep>& steps) {
  std::vector<std::string> keys;
  keys.reserve(steps.size());
  for (const OwnStep& step : steps) {
    keys.push_back(step.key);
  }
  return keys;
}

bool AnyRowHas(const std::vector<UiOwnRow>& rows, std::wstring_view text) {
  return std::any_of(rows.begin(), rows.end(), [text](const UiOwnRow& row) {
    return row.title.find(text) != std::wstring::npos || row.detail.find(text) != std::wstring::npos ||
           row.value.find(text) != std::wstring::npos;
  });
}

void TestParseLook() {
  const ServerLook look = ParseLook(kFresh);
  CHECK(look.read);
  CHECK(look.os == "debian" && look.version == "13" && look.arch == "x86_64");
  CHECK(look.uid == 0 && look.cpus == 1 && look.memoryMb == 1967 && look.diskMb == 24310);
  CHECK(look.listening.size() == 2);
  CHECK(look.listening.size() == 2 && look.listening[0].proto == "tcp" && look.listening[0].port == 22 &&
        look.listening[0].program == "sshd");
  CHECK(look.sshPorts == std::vector<int>{22});
  CHECK(look.ufw == "none" && look.congestion == "cubic" && look.upgrades == 14);
  CHECK(look.singbox.empty() && !look.packetlab && look.modules.empty());
  CHECK(Holder(look, "tcp", 22) == "sshd");
  CHECK(Holder(look, "udp", 22).empty() && Holder(look, "tcp", 443).empty());

  // Only what's between the markers counts: the shell's noise before, anything after.
  const ServerLook framed = ParseLook("os=evil\nuid=0\n@@look 1\nos=debian\nuid=1000\n@@look end\nuid=0\nos=evil\n");
  CHECK(framed.read && framed.os == "debian" && framed.uid == 1000);
  // Cut off on the way: not to be believed.
  CHECK(!ParseLook("@@look 1\nos=debian\nver=13\n").read);
  CHECK(!ParseLook("").read);

  // The key added before the look (KeyThenLookScript), a program-less listener, packetlab's modules.
  const ServerLook more = ParseLook(
      "@@key added\n@@look 1\nlisten=u 443\nlisten=x 1 junk\nlisten=t notaport sshd\nsshports=22 2222 22\n"
      "singbox=1.12.4\nforeign=shadowsocks:8080 vmess:None\npacketlab=1\nplref=62f9410abcdef\n"
      "pl=hy2\tup\t1\t9445/udp\tHysteria2\npl=reality\toff\t1\t8443/tcp\tVLESS + REALITY\n@@look end\n");
  CHECK(more.authorizedKey == "added");
  CHECK(more.listening.size() == 1 && more.listening[0].proto == "udp" && more.listening[0].program == "?");
  CHECK(more.sshPorts == (std::vector<int>{22, 2222}));
  CHECK(more.singbox == "1.12.4");
  CHECK(more.foreign == (std::vector<std::string>{"shadowsocks:8080", "vmess:None"}));
  CHECK(more.packetlab && more.packetlabRef == "62f9410abcdef" && more.packetlabDomain.empty());
  CHECK(more.modules.size() == 2 && more.modules[0].id == "hy2" && more.modules[0].status == "up" &&
        more.modules[0].can && more.modules[0].port == "9445/udp" && more.modules[0].name == "Hysteria2");
  CHECK(!more.foreignUnread);

  // A config there that couldn't be read: not known, which isn't "none".
  const ServerLook unread = ParseLook("@@look 1\nsingbox=1.12.4\nforeign=?\n@@look end\n");
  CHECK(unread.foreignUnread && unread.foreign.empty());
}

void TestLookFacts() {
  OwnFlow login;
  login.keyUsed = "id_ed25519";
  bool blocked = true;
  const std::vector<OwnFact> facts = LookFacts(ParseLook(kFresh), login, blocked);
  CHECK(!blocked);
  CHECK(!facts.empty() && facts[0].mark == OwnMark::Ok && facts[0].title == "Вошёл как root");
  CHECK(!facts.empty() && facts[0].detail.find("твоим ключом id_ed25519 из папки .ssh") != std::string::npos);
  {
    OwnFlow agent;  // a key of the user's agent, named by its comment: not a file in .ssh
    agent.keyUsed = "me@pc";
    agent.keyFromAgent = true;
    bool b = true;
    const std::vector<OwnFact> said = LookFacts(ParseLook(kFresh), agent, b);
    CHECK(!said.empty() && said[0].detail.find("твоим ключом me@pc из ssh-agent") != std::string::npos);
    CHECK(!said.empty() && said[0].detail.find(".ssh") == std::string::npos);
  }
  CHECK(std::none_of(facts.begin(), facts.end(), [](const OwnFact& f) { return f.mark == OwnMark::Fail; }));

  const auto blocks = [&login](std::string_view look) {
    bool b = false;
    LookFacts(ParseLook(look), login, b);
    return b;
  };
  CHECK(blocks("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=1000\n@@look end\n"));    // not root
  CHECK(blocks("@@look 1\nos=debian\nver=11\narch=x86_64\nuid=0\n@@look end\n"));       // too old
  CHECK(blocks("@@look 1\nos=ubuntu\nver=24.04\narch=x86_64\nuid=0\n@@look end\n"));    // not Debian
  CHECK(blocks("@@look 1\nos=debian\nver=13\narch=aarch64\nuid=0\n@@look end\n"));      // not x86_64
  CHECK(blocks("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\nlisten=t 443 nginx\n@@look end\n"));  // 443 taken
  CHECK(blocks("@@look 1\nos=debian\n"));                                                 // cut off
  CHECK(!blocks("@@look 1\nos=debian\nver=12\narch=x86_64\nuid=0\n@@look end\n"));      // 12: a warning only
  CHECK(!blocks("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\nlisten=t 443 haproxy\n@@look end\n"));

  // Somebody's sing-box with a config that can't be read: a warning, as with inbounds that were.
  {
    bool b = true;
    const std::vector<OwnFact> said = LookFacts(
        ParseLook("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\nsingbox=1.12.4\nforeign=?\n@@look end\n"), login, b);
    CHECK(!b && std::any_of(said.begin(), said.end(), [](const OwnFact& f) {
      return f.mark == OwnMark::Warn && f.detail.find("не разобрать") != std::string::npos;
    }));
  }

  // In by password, the key not put or not taken: the install goes by it, there's nothing to go on with.
  OwnFlow byPassword;
  byPassword.byPassword = true;
  const std::vector<OwnFact> failedKey =
      LookFacts(ParseLook("@@key failed\n@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\n@@look end\n"), byPassword,
                blocked);
  CHECK(blocked && !failedKey.empty() && failedKey[0].mark == OwnMark::Fail);
  ServerLook refused = ParseLook("@@key added\n@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\n@@look end\n");
  LookFacts(refused, byPassword, blocked);
  CHECK(!blocked);
  refused.authorizedKey = "refused";
  const std::vector<OwnFact> refusedKey = LookFacts(refused, byPassword, blocked);
  CHECK(blocked && !refusedKey.empty() && refusedKey[0].detail.find("PubkeyAuthentication") != std::string::npos);
}

void TestPlan() {
  const ServerLook fresh = ParseLook(kFresh);
  std::vector<OwnChoice> choices = PlanChoices(fresh);
  CHECK(choices.size() == 7);
  for (const std::string_view key : {"reality", "hy2", "anytls-reality", "upgrade", "firewall", "tune"}) {
    const OwnChoice& choice = Choice(choices, key);
    CHECK(choice.on && choice.can);
  }
  const OwnChoice& telemt = Choice(choices, "telemt");
  CHECK(!telemt.on && telemt.can);  // asked for, not by default
  CHECK(std::count_if(choices.begin(), choices.end(), [](const OwnChoice& c) { return c.server; }) == 3);

  CHECK(Keys(PlanSteps(choices, fresh)) == (std::vector<std::string>{"sni", "check", "fetch", "base", "reality", "hy2",
                                                                      "anytls-reality", "verify", "config"}));
  CHECK(NeedsSni(choices, fresh) == 2);  // VLESS and AnyTLS over REALITY, both new
  CHECK(InstallLine(Server(), choices) ==
        "ADDR=203.0.113.7 SOV_MODS=reality,hy2,anytls-reality SOV_DROP= SOV_UPGRADE=1 SOV_UFW=reset SOV_TUNE=1 "
        "SOV_CORE= sh -s");
  // The sites the client found go in front of the line, only names that are names.
  CHECK(WithSni(InstallLine(Server(), choices), {"shop.example.com", "www.cafe.example"}, "203.0.113.7/22") ==
        "SOV_SNI=shop.example.com,www.cafe.example SOV_SNI_NET=203.0.113.7/22 ADDR=203.0.113.7 "
        "SOV_MODS=reality,hy2,anytls-reality SOV_DROP= SOV_UPGRADE=1 SOV_UFW=reset SOV_TUNE=1 SOV_CORE= sh -s");
  CHECK(WithSni("sh -s", {"a.example", "bad name", "a.example", "x;reboot", "B.example", "b.example"}, "") ==
        "SOV_SNI=a.example,b.example sh -s");
  // A network that isn't an address and /22: left out, the sites still go.
  for (const std::string_view net : {"203.0.113.7/24", "203.0.113/22", "203.0.113.7/22;reboot", "/22", "x"}) {
    CHECK(WithSni("sh -s", {"a.example"}, net) == "SOV_SNI=a.example sh -s");
  }
  CHECK(WithSni("sh -s", {}, "203.0.113.7/22") == "sh -s");
  CHECK(WithSni("sh -s", {"$(reboot)"}, "203.0.113.7/22") == "sh -s");
  CHECK(WithSni("", {"a.example"}, "203.0.113.7/22").empty());
  const std::string note = PlanNote(choices, fresh);
  CHECK(note.find("Займёт") != std::string::npos);

  // No protocol for the client: nothing to run. A host that isn't one: nothing either.
  std::vector<OwnChoice> none = choices;
  for (const std::string_view key : {"reality", "hy2", "anytls-reality"}) {
    Choice(none, key).on = false;
  }
  CHECK(InstallLine(Server(), none).empty());
  Choice(none, "telemt").on = true;
  CHECK(InstallLine(Server(), none).empty());  // MTProxy alone gives the client no server
  OwnServer bad = Server();
  bad.host = "203.0.113.7;reboot";
  CHECK(InstallLine(bad, choices).empty());

  // Keep the firewall, no upgrade, no tuning.
  std::vector<OwnChoice> light = choices;
  Choice(light, "upgrade").on = false;
  Choice(light, "firewall").on = false;
  Choice(light, "tune").on = false;
  CHECK(InstallLine(Server(), light).find("SOV_UPGRADE=0 SOV_UFW=keep SOV_TUNE=0") != std::string::npos);
  const std::vector<OwnStep> lightSteps = PlanSteps(light, fresh);
  CHECK(lightSteps.size() > 3 && lightSteps[3].name == "sing-box, haproxy, firewall");

  // A port held by someone else: that protocol can't go; one held by an inbound the installer drops can.
  const ServerLook held = ParseLook(
      "@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\nlisten=u 9445 wireguard\nlisten=t 8443 sing-box\n"
      "singbox=1.12.4\nforeign=vless:8443\n@@look end\n");
  const std::vector<OwnChoice> heldChoices = PlanChoices(held);
  const OwnChoice& hy2 = Choice(heldChoices, "hy2");
  CHECK(!hy2.can && !hy2.on && hy2.why == "9445/UDP занят программой wireguard");
  const OwnChoice& reality = Choice(heldChoices, "reality");
  CHECK(reality.can && reality.on);  // sing-box holds 8443 for an inbound the installer drops
  CHECK(PlanNote(heldChoices, held).find("vless на 8443") != std::string::npos);

  // Installed before: what's there stays on, the rest off; one turned off is dropped.
  const ServerLook installed = ParseLook(
      "@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\npacketlab=1\nplref=62f9410\n"
      "pl=reality\tup\t1\t8443/tcp\tVLESS + REALITY\npl=hy2\tup\t1\t9445/udp\tHysteria2\n"
      "pl=anytls-reality\toff\t1\t8448/tcp\tAnyTLS + REALITY\n@@look end\n");
  std::vector<OwnChoice> again = PlanChoices(installed);
  CHECK(Choice(again, "reality").on && Choice(again, "hy2").on && !Choice(again, "anytls-reality").on);
  CHECK(!Choice(again, "upgrade").on);  // packetlab there: the system is left as it is unless asked
  Choice(again, "hy2").on = false;
  CHECK(InstallLine(Server(), again).find("SOV_MODS=reality SOV_DROP=hy2 ") != std::string::npos);
  const std::vector<std::string> againSteps = Keys(PlanSteps(again, installed));
  CHECK(std::find(againSteps.begin(), againSteps.end(), "drop:hy2") != againSteps.end());
  // REALITY already up, AnyTLS off: no site to look for, no "sni" step.
  CHECK(NeedsSni(again, installed) == 0 && againSteps.front() != "sni");
  Choice(again, "anytls-reality").on = true;  // off there, turned on: installed anew, a site wanted
  CHECK(NeedsSni(again, installed) == 1 && Keys(PlanSteps(again, installed)).front() == "sni");
  std::vector<OwnChoice> noReality = choices;
  Choice(noReality, "reality").on = false;
  Choice(noReality, "anytls-reality").on = false;
  CHECK(NeedsSni(noReality, fresh) == 0 && Keys(PlanSteps(noReality, fresh)).front() == "check");
  CHECK(PlanNote(again, installed).find("Hysteria2 будет убран") != std::string::npos);

  // packetlab with a domain: its installer isn't run, the system not touched.
  const ServerLook domain = ParseLook(
      "@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\npacketlab=1\npldomain=vpn.example.org\nupgrades=3\n"
      "pl=reality\tup\t1\t8443/tcp\tVLESS + REALITY\n@@look end\n");
  const std::vector<OwnChoice> kept = PlanChoices(domain);
  for (const std::string_view key : {"upgrade", "firewall", "tune"}) {
    CHECK(!Choice(kept, key).can && !Choice(kept, key).on);
  }
  const std::vector<std::string> keptSteps = Keys(PlanSteps(kept, domain));
  CHECK(std::find(keptSteps.begin(), keptSteps.end(), "fetch") == keptSteps.end());
  CHECK(std::find(keptSteps.begin(), keptSteps.end(), "base") == keptSteps.end());
}

// sing-box on the server brought up to the client's own (SOV_CORE): when, when not, what it says.
void TestCore() {
  CHECK(CoreOlder("1.14.8", "1.14.9") && CoreOlder("1.9.9", "1.10.0") && CoreOlder("1.14.9", "2.0.0"));
  CHECK(!CoreOlder("1.14.9", "1.14.9") && !CoreOlder("1.14.10", "1.14.9") && !CoreOlder("1.15.0", "1.14.9"));
  CHECK(CoreOlder("1.15.0-beta.1", "1.15.0") && !CoreOlder("1.15.0", "1.15.0-beta.1"));
  CHECK(!CoreOlder("1.15.0-beta.1", "1.15.0-beta.2"));  // two betas: not told apart, left alone
  CHECK(CoreOlder("1.14.8+custom", "1.14.9"));
  for (const std::string_view bad : {"", "1.14", "1.14.x", "v1.14.8", "1.14.8.1", "garbage", "1..9"}) {
    CHECK(!CoreOlder(bad, "1.14.9") && !CoreOlder("1.14.9", bad));
  }
  const std::string core(CoreVersion());
  CHECK(std::count(core.begin(), core.end(), '.') == 2 && !core.starts_with("v"));
  CHECK(CoreOlder("0.0.1", core) && !CoreOlder(core, core));

  // An older official package: on by default, its step after the base one, the line carries the version.
  const ServerLook old = ParseLook("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\nsingbox=1.0.0\npacketlab=1\n"
                                   "pl=reality\tup\t1\t8443/tcp\tVLESS + REALITY\n@@look end\n");
  CHECK(old.singbox == "1.0.0" && old.singboxCustom.empty());
  std::vector<OwnChoice> choices = PlanChoices(old);
  const OwnChoice& up = Choice(choices, "core");
  CHECK(up.can && up.on && up.server && up.name == "Обновить sing-box до " + core);
  CHECK(up.detail.starts_with("сейчас 1.0.0"));
  const std::vector<std::string> steps = Keys(PlanSteps(choices, old));
  const auto base = std::find(steps.begin(), steps.end(), "base");
  CHECK(base != steps.end() && base + 1 != steps.end() && *(base + 1) == "core");
  OwnFlow planned;
  planned.steps = PlanSteps(choices, old);
  CHECK(Step(planned, "core").name == "sing-box 1.0.0 → " + core);
  CHECK(InstallLine(Server(), choices).find(" SOV_CORE=" + core + " sh -s") != std::string::npos);
  CHECK(PlanNote(choices, old).find("прервётся на несколько секунд") != std::string::npos);
  bool blocked = true;
  const std::vector<OwnFact> facts = LookFacts(old, OwnFlow{}, blocked);
  CHECK(std::any_of(facts.begin(), facts.end(), [&core](const OwnFact& f) {
    return f.detail.find("в клиенте новее, " + core) != std::string::npos;
  }));
  Choice(choices, "core").on = false;  // turned off: no step, no version
  CHECK(!HasStep(PlanSteps(choices, old), "core") && InstallLine(Server(), choices).find(" SOV_CORE= sh -s") != std::string::npos);
  CHECK(PlanNote(choices, old).find("прервётся") == std::string::npos);

  // The same as the client's, a build with Mieru, one not from the package: shown, can't.
  const auto with = [](const std::string& lines) {
    return ParseLook("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\n" + lines + "@@look end\n");
  };
  const std::vector<OwnChoice> same = PlanChoices(with("singbox=" + core + "\n"));
  CHECK(!Choice(same, "core").can && !Choice(same, "core").on &&
        Choice(same, "core").why == "на сервере " + core + ", как в клиенте");
  const ServerLook mieruLook = with("singbox=1.0.0\nsbcustom=mieru\n");
  CHECK(mieruLook.singboxCustom == "mieru");
  const std::vector<OwnChoice> mieru = PlanChoices(mieruLook);
  CHECK(!Choice(mieru, "core").can && !Choice(mieru, "core").on &&
        Choice(mieru, "core").why.find("Mieru") != std::string::npos);
  const std::vector<OwnChoice> byHand = PlanChoices(with("singbox=1.0.0\nsbcustom=nodeb\n"));
  CHECK(!Choice(byHand, "core").can && Choice(byHand, "core").why.find("не пакетом") != std::string::npos);
  const std::vector<OwnChoice> newer = PlanChoices(with("singbox=99.0.0\n"));
  CHECK(!Choice(newer, "core").can && Choice(newer, "core").why.find("не старше") != std::string::npos);
  const std::vector<OwnChoice> none = PlanChoices(with(""));
  CHECK(std::none_of(none.begin(), none.end(), [](const OwnChoice& c) { return c.key == "core"; }));

  // packetlab with a domain: the system left alone, sing-box still can be brought up.
  const ServerLook domain = with("singbox=1.0.0\npacketlab=1\npldomain=vpn.example.org\n"
                                 "pl=reality\tup\t1\t8443/tcp\tVLESS + REALITY\n");
  const std::vector<OwnChoice> kept = PlanChoices(domain);
  CHECK(Choice(kept, "core").on && !Choice(kept, "upgrade").can);
  CHECK(Keys(PlanSteps(kept, domain)) == (std::vector<std::string>{"check", "core", "reality", "verify", "config"}));

  // What the page keeps: brought up, or not and why (the old one runs on).
  for (const bool fine : {true, false}) {
    OwnFlow flow;
    flow.stage = OwnStage::Installing;
    flow.look = old;
    flow.choices = PlanChoices(old);
    flow.steps = PlanSteps(flow.choices, old);
    InstallReader reader;
    ReadInstallLine(reader, flow, "@@sov step core", 1000);
    ReadInstallLine(reader, flow,
                    fine ? "@@sov ok core 1.0.0 → " + core : "@@sov warn core новый не принимает конфиг сервера: x",
                    1030);
    ReadInstallLine(reader, flow, "@@sov done", 1040);
    FinishInstall(flow, 1041);
    const std::string said = fine ? "sing-box обновлён: 1.0.0 → " + core
                                  : "! sing-box не обновлён: новый не принимает конфиг сервера: x";
    CHECK(std::find(flow.changes.begin(), flow.changes.end(), said) != flow.changes.end());
  }
}

// REALITY up with a site that isn't next to the server: told, and given another when asked ("sites").
void TestSites() {
  const auto with = [](const std::string& sites, std::string_view anytls = "up") {
    return ParseLook("@@look 1\nos=debian\nver=13\narch=x86_64\nuid=0\npacketlab=1\nplref=62f9410\n"
                     "pl=reality\tup\t1\t8443/tcp\tVLESS + REALITY\npl=hy2\tup\t1\t443/udp\tHysteria2\n"
                     "pl=anytls-reality\t" +
                     std::string(anytls) + "\t1\t8448/tcp\tAnyTLS + REALITY\n" + sites + "@@look end\n");
  };
  const auto offered = [](const std::vector<OwnChoice>& choices) {
    return std::any_of(choices.begin(), choices.end(), [](const OwnChoice& c) { return c.key == "sites"; });
  };
  const auto fact = [](const ServerLook& look, OwnMark mark, std::string_view title) {
    bool blocked = true;
    const std::vector<OwnFact> facts = LookFacts(look, OwnFlow{}, blocked);
    return !blocked && std::any_of(facts.begin(), facts.end(),
                                   [&](const OwnFact& f) { return f.mark == mark && f.title == title; });
  };

  // The line: a protocol of the two, a name that is one (it goes into a command line), a word known.
  const ServerLook odd = with("site=hy2 a.example near\nsite=reality a;reboot far\nsite=reality $(x).example far\n"
                              "site=reality www.bing.com where\nsite=reality www.bing.com\nsite=\n"
                              "site=reality www.bing.com far\nsite=reality www.other.com near\n");
  CHECK(odd.sites.size() == 1 && odd.sites[0].module == "reality" && odd.sites[0].name == "www.bing.com" &&
        odd.sites[0].where == "far");

  // Both next to the server, or not said (an older packetlab): nothing to change.
  const ServerLook near2 = with("site=reality a.example near\nsite=anytls-reality b.example near\n");
  CHECK(!offered(PlanChoices(near2)) && !offered(PlanChoices(with(""))));
  CHECK(fact(near2, OwnMark::Ok, "REALITY выглядит как a.example, b.example"));

  // Both of another network: offered, not by itself - the other devices' links stop working with it.
  const ServerLook away = with("site=reality www.bing.com far\nsite=anytls-reality www.ebay.com far\n");
  CHECK(fact(away, OwnMark::Info, "REALITY выглядит как www.bing.com, www.ebay.com"));
  std::vector<OwnChoice> choices = PlanChoices(away);
  OwnChoice& sites = Choice(choices, "sites");
  CHECK(sites.can && !sites.on && sites.server && sites.detail.starts_with("сейчас www.bing.com, www.ebay.com · "));
  CHECK(NeedsSni(choices, away) == 0 && !HasStep(PlanSteps(choices, away), "sites") &&
        !HasStep(PlanSteps(choices, away), "sni"));
  CHECK(InstallLine(Server(), choices).find("SOV_SITES") == std::string::npos);
  CHECK(PlanNote(choices, away).find("Сайт REALITY") == std::string::npos);
  sites.on = true;
  CHECK(NeedsSni(choices, away) == 2);
  CHECK(InstallLine(Server(), choices).ends_with(" SOV_SITES=reality:www.bing.com,anytls-reality:www.ebay.com sh -s"));
  CHECK(PlanNote(choices, away).find("Сайт REALITY сменится") != std::string::npos);
  const std::vector<std::string> steps = Keys(PlanSteps(choices, away));
  CHECK(steps.front() == "sni" && steps.size() > 3 && steps[steps.size() - 3] == "sites" &&
        steps[steps.size() - 2] == "verify");
  // One of the two is to go: its site isn't looked for.
  Choice(choices, "anytls-reality").on = false;
  CHECK(NeedsSni(choices, away) == 1);
  CHECK(InstallLine(Server(), choices).ends_with(" SOV_SITES=reality:www.bing.com sh -s"));
  Choice(choices, "reality").on = false;  // both: no step at all
  CHECK(NeedsSni(choices, away) == 0 && !HasStep(PlanSteps(choices, away), "sites") &&
        InstallLine(Server(), choices).find("SOV_SITES") == std::string::npos);

  // One next to the server already, one gone: only that one, and by default - REALITY doesn't work.
  const ServerLook gone = with("site=reality a.example near\nsite=anytls-reality b.example gone\n");
  CHECK(fact(gone, OwnMark::Warn, "Сайт REALITY не отвечает: b.example"));
  const std::vector<OwnChoice> urgent = PlanChoices(gone);
  CHECK(Choice(urgent, "sites").on && Choice(urgent, "sites").detail.starts_with("сейчас b.example (не отвечает)"));
  CHECK(NeedsSni(urgent, gone) == 1 &&
        InstallLine(Server(), urgent).ends_with(" SOV_SITES=anytls-reality:b.example sh -s"));
  // A protocol that isn't up is put anew, with a site of its own then: nothing to change.
  CHECK(!offered(PlanChoices(with("site=anytls-reality b.example gone\n", "off"))));

  // What the page keeps, by how it ended.
  const auto ended = [&](const std::string& line) {
    OwnFlow flow;
    flow.stage = OwnStage::Installing;
    flow.look = away;
    flow.choices = PlanChoices(away);
    Choice(flow.choices, "sites").on = true;
    flow.steps = PlanSteps(flow.choices, away);
    InstallReader reader;
    ReadInstallLine(reader, flow, "@@sov step sites", 1000);
    ReadInstallLine(reader, flow, line, 1030);
    ReadInstallLine(reader, flow, "@@sov done", 1040);
    FinishInstall(flow, 1041);
    return flow.changes;
  };
  CHECK(ended("@@sov ok sites www.bing.com → a.example, www.ebay.com → b.example") ==
        (std::vector<std::string>{"сайт REALITY: www.bing.com → a.example, www.ebay.com → b.example",
                                  "! другим устройствам нужны новые ссылки: страница «Поделиться»"}));
  CHECK(ended("@@sov warn sites с новым сайтом REALITY не пропускает, вернул прежний") ==
        std::vector<std::string>{"! сайт REALITY не сменён: с новым сайтом REALITY не пропускает, вернул прежний"});
  CHECK(ended("@@sov skip sites уже сменён: a.example").empty());
}

// Cut off as REALITY's site changes: with which config the client tries to get back.
void TestWayBack() {
  OwnFlow flow;
  InstallReader reader;
  const auto ways = [&reader] {
    std::vector<int> changes;  // the misses at which the config changes; the old one's as minus
    for (int misses = 0; misses <= 12; ++misses) {
      if (const WayBack way = NextWay(reader, misses); way != WayBack::Same) {
        changes.push_back(way == WayBack::New ? misses : -misses);
      }
    }
    return changes;
  };
  CHECK(ways().empty());  // none given: the one there is
  ReadInstallLine(reader, flow, "@@sov step sites", 1000);
  ReadInstallLine(reader, flow, "@@sov config", 1001);
  ReadInstallLine(reader, flow, R"({"outbounds":[{"tag":"first"}]})", 1002);
  CHECK(ways().empty());  // cut in the middle of it: half a config is none
  ReadInstallLine(reader, flow, "@@sov end", 1003);
  CHECK(ways() == (std::vector<int>{3, -7, 10}));  // the last tries, and what stays, are with the new one
  // The install's own at its end: from its first line to its last the first one doesn't count, nor stay.
  ReadInstallLine(reader, flow, "@@sov config", 1010);
  CHECK(!reader.configEnded && reader.config.empty() && ways().empty());
  ReadInstallLine(reader, flow, R"({"outbounds":[{"tag":"second"}]})", 1011);
  ReadInstallLine(reader, flow, "@@sov end", 1012);
  CHECK(ServerNames(reader.config) == "second");
  ReadInstallLine(reader, flow, "@@sov done", 1013);
  CHECK(ways().empty());  // over: nothing to get back to

  NoteCut(flow, 3, 1100, WayBack::New);
  CHECK(flow.tail.back().find("с новой конфигурацией") != std::string::npos);
  NoteCut(flow, 7, 1101, WayBack::Old);
  CHECK(flow.tail.back().find("возвращаю прежнюю") != std::string::npos);
}

OwnFlow Planned() {
  OwnFlow flow;
  flow.stage = OwnStage::Installing;
  flow.look = ParseLook(kFresh);
  flow.choices = PlanChoices(flow.look);
  flow.steps = PlanSteps(flow.choices, flow.look);
  flow.startedAt = 1000;
  return flow;
}

void TestInstallLines() {
  OwnFlow flow = Planned();
  InstallReader reader;
  CHECK(ReadInstallLine(reader, flow, "@@sov step check", 1001) == "@@sov step check");
  CHECK(Step(flow, "check").mark == OwnMark::Running && Step(flow, "check").started == 1001);
  ReadInstallLine(reader, flow, "\x1b[32mchecking\x1b[0m\r", 1002);
  CHECK(flow.lines == 1 && flow.tail.size() == 1 && flow.tail.back() == "checking" && flow.lastLineAt == 1002);
  ReadInstallLine(reader, flow, "   ", 1003);  // blank: not a line
  CHECK(flow.lines == 1);
  ReadInstallLine(reader, flow, "@@sov ok check", 1004);
  CHECK(Step(flow, "check").mark == OwnMark::Ok && Step(flow, "check").ended == 1004);
  // A step begun closes the one before as done.
  ReadInstallLine(reader, flow, "@@sov step fetch", 1005);
  ReadInstallLine(reader, flow, "@@sov step base", 1006);
  CHECK(Step(flow, "fetch").mark == OwnMark::Ok);
  CHECK(Step(flow, "base").mark == OwnMark::Running && flow.tail.empty());
  // packetlab's lines in the base step: what changed.
  ReadInstallLine(reader, flow, "  \x1b[32m✓\x1b[0m система обновлена", 1007);
  ReadInstallLine(reader, flow, "  ✓ bbr + fq, буферы", 1008);
  ReadInstallLine(reader, flow, "  ✓ bbr + fq, буферы", 1009);  // said twice, kept once
  ReadInstallLine(reader, flow, "  ! что-то пошло не так", 1010);
  ReadInstallLine(reader, flow, "Get:1 http://deb.debian.org trixie InRelease", 1011);
  CHECK(flow.changes == (std::vector<std::string>{"обновлены пакеты системы", "BBR, буферы 32 МБ, очереди и таймауты ядра",
                                                  "! что-то пошло не так"}));
  CHECK(flow.tail.size() == 4);  // the last four
  ReadInstallLine(reader, flow, "@@sov ok base", 1012);
  ReadInstallLine(reader, flow, "@@sov step reality", 1013);
  ReadInstallLine(reader, flow, "@@sov skip reality уже стоит", 1014);
  CHECK(Step(flow, "reality").mark == OwnMark::Info && Step(flow, "reality").detail == "уже стоит");
  ReadInstallLine(reader, flow, "@@sov step mystery", 1015);  // one the plan didn't have
  CHECK(HasStep(flow.steps, "mystery") && Step(flow, "mystery").mark == OwnMark::Running);

  // The client's config and the tg link stay in the reader: not in the flow, not in the log.
  const std::string configSays = ReadInstallLine(reader, flow, "@@sov config", 1016);
  CHECK(reader.inConfig && configSays.find("outbounds") == std::string::npos);
  CHECK(ReadInstallLine(reader, flow, R"({"outbounds":[{"tag":"REALITY","password":"secret-key"}]})", 1017).empty());
  CHECK(ReadInstallLine(reader, flow, "@@sov end", 1018) == "@@sov end");
  CHECK(!reader.inConfig && reader.configEnded && reader.config.find("secret-key") != std::string::npos);
  // An older script's tg link: never into the log or the tail (the Share page reads links now).
  const std::string tgSays = ReadInstallLine(reader, flow, "@@sov tg tg://proxy?server=203.0.113.7&secret=ee11", 1019);
  CHECK(tgSays.find("ee11") == std::string::npos);
  for (const std::string& line : flow.tail) {
    CHECK(line.find("ee11") == std::string::npos);
    CHECK(line.find("secret") == std::string::npos);
  }
  CHECK(ServerNames(reader.config) == "REALITY");

  ReadInstallLine(reader, flow, "@@sov step anytls-reality", 1020);
  ReadInstallLine(reader, flow, "@@sov ok anytls-reality выглядит как shop.example.com", 1020);
  CHECK(Step(flow, "anytls-reality").detail == "выглядит как shop.example.com");
  ReadInstallLine(reader, flow, "@@sov done", 1021);
  CHECK(reader.done && Step(flow, "mystery").mark == OwnMark::Ok);
  FinishInstall(flow, 1192);
  CHECK(std::find(flow.changes.begin(), flow.changes.end(), "поставлен AnyTLS + REALITY, выглядит как shop.example.com") !=
        flow.changes.end());
  CHECK(flow.stage == OwnStage::Done && flow.endedAt == 1192);
  const UiOwnFlow done = ScreenOf(flow, Server(), false, true, false, 1200);
  CHECK(done.strip == 4 && !done.stripFailed && !done.vpnOn);
  CHECK(done.banner.find(L"за 3:12") != std::wstring::npos);
  CHECK(!done.rows.empty() && !done.changes.empty());
  CHECK(!AnyRowHas(done.rows, L"secret") && !AnyRowHas(done.changes, L"secret") &&
        done.log.find(L"secret") == std::wstring::npos);
}

void TestInstallEnds() {
  // A protocol fails: the reason under its row, "Без …" when others are on.
  {
    OwnFlow flow = Planned();
    InstallReader reader;
    for (const std::string_view key : {"check", "fetch", "base", "reality"}) {
      ReadInstallLine(reader, flow, "@@sov step " + std::string(key), 1100);
    }
    ReadInstallLine(reader, flow, "@@sov step hy2", 1110);
    ReadInstallLine(reader, flow, "@@sov why порт 9445/UDP не открылся снаружи: хостер режет UDP?", 1111);
    ReadInstallLine(reader, flow, "@@sov fail hy2", 1112);
    CHECK(reader.failed && flow.failedKey == "hy2" && Step(flow, "hy2").mark == OwnMark::Fail);
    FailInstall(flow, reader, {}, 1113);
    CHECK(flow.stage == OwnStage::Failed && !flow.entering && !flow.busy);
    CHECK(flow.message.starts_with("Hysteria2: порт 9445/UDP не открылся"));
    CHECK(flow.message.find("UDP? Что успело") != std::string::npos);
    CHECK(flow.message.find("Повторить") != std::string::npos);
    CHECK(Step(flow, "reality").mark == OwnMark::Ok);
    const UiOwnFlow ui = ScreenOf(flow, Server(), false, false, true, 1114);
    CHECK(ui.strip == 3 && ui.stripFailed && ui.without == L"Без Hysteria2");
    CHECK(AnyRowHas(ui.rows, L"порт 9445/UDP не открылся"));
  }
  // The check fails: nothing changed on the server.
  {
    OwnFlow flow = Planned();
    InstallReader reader;
    ReadInstallLine(reader, flow, "@@sov step check", 1100);
    ReadInstallLine(reader, flow, "@@sov fail check", 1101);
    FailInstall(flow, reader, {}, 1102);
    CHECK(flow.message.find("ничего не менялось") != std::string::npos);
    CHECK(ScreenOf(flow, Server(), false, false, true, 1103).without.empty());
  }
  // Stopped when asked: nothing failed, "Повторить" goes on.
  {
    OwnFlow flow = Planned();
    InstallReader reader;
    ReadInstallLine(reader, flow, "@@sov step check", 1100);
    ReadInstallLine(reader, flow, "@@sov step fetch", 1101);
    ReadInstallLine(reader, flow, "@@sov stopped", 1102);
    FailInstall(flow, reader, {}, 1103);
    CHECK(reader.stopped && flow.failedKey.empty() && flow.message.starts_with("Остановлено"));
    CHECK(Step(flow, "fetch").mark == OwnMark::Ok);
  }
  // The connection dropped half way: the step it was on failed, ssh's words kept.
  {
    OwnFlow flow = Planned();
    InstallReader reader;
    ReadInstallLine(reader, flow, "@@sov step check", 1100);
    ReadInstallLine(reader, flow, "@@sov step fetch", 1101);
    FailInstall(flow, reader, "Connection reset by peer", 1102);
    CHECK(flow.failedKey == "fetch" && Step(flow, "fetch").mark == OwnMark::Fail);
    CHECK(flow.message.find("Связь оборвалась") != std::string::npos && flow.why == "Connection reset by peer");
  }
  // Never begun: ssh's own words.
  {
    OwnFlow flow = Planned();
    const InstallReader reader;
    FailInstall(flow, reader, "Connection timed out", 1100);
    CHECK(flow.message == "Connection timed out");
  }
}

void TestAuthLog() {
  const AuthLog keyed = ParseAuthLog(
      "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2\r\n"
      "debug1: Authentications that can continue: publickey,password\r\n"
      "debug1: Offering public key: C:\\Users\\A B/.ssh/id_rsa RSA SHA256:aaa\r\n"
      "debug1: Authentications that can continue: publickey,password\r\n"
      "debug1: Offering public key: C:\\Users\\A B/.ssh/id_ed25519 ED25519 SHA256:bbb\r\n"
      "debug1: Offering public key: C:\\Users\\A B/.ssh/id_ed25519 ED25519 SHA256:bbb\r\n"
      "debug1: Server accepts key: C:\\Users\\A B/.ssh/id_ed25519 ED25519 SHA256:bbb\r\n"
      "Authenticated to 203.0.113.7 ([203.0.113.7]:22) using \"publickey\".\r\n");
  CHECK(keyed.offered == (std::vector<std::string>{"id_rsa", "id_ed25519"}));
  CHECK(keyed.accepted == "C:\\Users\\A B/.ssh/id_ed25519" && !keyed.acceptedAgent);
  CHECK(keyed.authenticated && !keyed.byPassword && keyed.passwordAllowed && !keyed.denied);

  const AuthLog agent = ParseAuthLog(
      "debug1: Offering public key: me@pc ED25519 SHA256:ddd agent\r\n"
      "debug1: Server accepts key: me@pc ED25519 SHA256:ddd agent\r\n"
      "Authenticated to 203.0.113.7 ([203.0.113.7]:22) using \"publickey\".\r\n");
  CHECK(agent.accepted == "me@pc" && agent.acceptedAgent && agent.authenticated);
  CHECK(ParseAuthLog("debug1: Server accepts key: C:\\k/id_ed25519 ED25519 SHA256:eee explicit agent\n").acceptedAgent);

  const AuthLog denied = ParseAuthLog(
      "debug1: Authentications that can continue: publickey\n"
      "debug1: Offering public key: sovereign ED25519 SHA256:ccc agent\n"
      "root@203.0.113.7: Permission denied (publickey).\n");
  CHECK(denied.denied && !denied.authenticated && !denied.passwordAllowed);
  CHECK(denied.offered == (std::vector<std::string>{"sovereign"}));

  const AuthLog password = ParseAuthLog("Authenticated to 203.0.113.7 ([203.0.113.7]:22) using \"password\".\n");
  CHECK(password.authenticated && password.byPassword);
  CHECK(ParseAuthLog("debug1: Authentications that can continue: publickey,keyboard-interactive\n").passwordAllowed);

  CHECK(WithoutDebug("OpenSSH_9.5\ndebug1: x\n\nssh: connect to host 203.0.113.7 port 22: Connection refused\n") ==
        "ssh: connect to host 203.0.113.7 port 22: Connection refused\n");
}

void TestHostKey() {
  const std::string ed = "203.0.113.7 ssh-ed25519 " + std::string(kEd25519);
  const std::string scan = "# 203.0.113.7:22 SSH-2.0-OpenSSH_10.0p2 Debian-7\n"
                           "203.0.113.7 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7\n"
                           "203.0.113.7 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=\n"
                           "203.0.113.7 ssh-ed25519 not;base64\n" +
                           ed + "\r\n";
  CHECK(PickHostKey(scan) == ed);
  CHECK(PickHostKey("203.0.113.7 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7\n") ==
        "203.0.113.7 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7");
  CHECK(PickHostKey("# nothing\n\n").empty());
  // '@' opens a marker in known_hosts, not a name: such a line written down would never be known.
  CHECK(PickHostKey("@203.0.113.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n").empty());
  CHECK(PickHostKey("203.0.113.7 ssh-dss AAAAB3NzaC1kc3M=\n").empty());

  CHECK(HostKeyAlgorithms(ed) == "ssh-ed25519");
  CHECK(HostKeyAlgorithms("h ecdsa-sha2-nistp256 AAAA") == "ecdsa-sha2-nistp256");
  CHECK(HostKeyAlgorithms("h ssh-rsa AAAA") == "rsa-sha2-512,rsa-sha2-256");
  CHECK(HostKeyAlgorithms("h ssh-dss AAAA").empty());

  OwnServer onPort = Server();
  CHECK(KnownHostName(onPort) == "203.0.113.7");
  onPort.sshPort = 2222;
  CHECK(KnownHostName(onPort) == "[203.0.113.7]:2222");

  const std::string other = "198.51.100.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther\n";
  CHECK(KnownHostState("", ed) == 0);
  CHECK(KnownHostState(other, ed) == 0);
  CHECK(KnownHostState(other + ed + "\n", ed) == 1);
  CHECK(KnownHostState("198.51.100.2,203.0.113.7 ssh-ed25519 " + std::string(kEd25519) + "\n", ed) == 1);
  CHECK(KnownHostState("203.0.113.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIChanged\n", ed) == 2);
  CHECK(KnownHostState("203.0.113.7 ecdsa-sha2-nistp256 AAAAE2Vj\n", ed) == 2);
  // Another kind of key for a server that is known: somebody in between may offer just that, asked again.
  CHECK(KnownHostState("203.0.113.7 ecdsa-sha2-nistp256 AAAAE2Vj\n" + ed + "\n", ed) == 1);
  CHECK(KnownHostState("# 203.0.113.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIChanged\n", ed) == 0);
  CHECK(KnownHostState("@revoked 203.0.113.7 ssh-ed25519 " + std::string(kEd25519) + "\n", ed) == 0);
  CHECK(KnownHostState("[203.0.113.7]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIChanged\n", ed) == 0);

  // Trusted: the server's old lines out, the others and comments kept, the new one last; twice is once.
  const std::string known = "# mine\n" + other + "203.0.113.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIChanged\n" +
                            "203.0.113.7 ecdsa-sha2-nistp256 AAAAE2Vj\n";
  const std::string trusted = WithHostKey(known, ed);
  CHECK(trusted == "# mine\n" + other + ed + "\n");
  CHECK(KnownHostState(trusted, ed) == 1);
  CHECK(WithHostKey(trusted, ed) == trusted);
  CHECK(WithHostKey("", ed) == ed + "\n");

  CHECK(FingerprintFrom("256 SHA256:q3Vb0f7mN1pX root@vps (ED25519)\r\n") == "ED25519 SHA256:q3Vb0f7mN1pX");
  CHECK(FingerprintFrom("256 SHA256:q3Vb0f7mN1pX no comment\n") == "SHA256:q3Vb0f7mN1pX");
  CHECK(FingerprintFrom("(stdin) is not a public key file.\n").empty());
  CHECK(FingerprintFrom("").empty());
}

void TestScripts() {
  const std::string_view look = LookScript();
  CHECK(look.starts_with("#!/bin/sh\n") && look.find('\r') == std::string_view::npos);
  CHECK(look.find("@@look end") != std::string_view::npos);
  CHECK(InstallScriptV3().find('\r') == std::string_view::npos && !InstallScriptV3().empty());

  const std::string key = "ssh-ed25519 " + std::string(kEd25519) + " sovereign";
  const std::string withKey = KeyThenLookScript(key + "\r\n");
  CHECK(withKey.starts_with("#!/bin/sh\nKEY='" + key + "'"));
  CHECK(withKey.find("@@look end") != std::string::npos && withKey.find('\r') == std::string::npos);
  // Anything but one plain key line: no script at all (it goes into sh between quotes).
  CHECK(KeyThenLookScript("ssh-ed25519 AAAA' ; reboot ; ' sovereign").empty());
  CHECK(KeyThenLookScript("ssh-rsa " + std::string(kEd25519) + " sovereign").empty());
  CHECK(KeyThenLookScript("ssh-ed25519 " + std::string(kEd25519) + " other").empty());
  CHECK(KeyThenLookScript("ssh-ed25519  sovereign").empty());
  CHECK(KeyThenLookScript("").empty());

  // The key in Windows' key storage (since 0.6.62), and the script that adds it alone.
  const std::string ecdsa =
      "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBERERERERERERERERERERERERERERER"
      "ERERERERERERERERERERERERERERERERERERERERERERERERERERERE= sovereign";
  CHECK(KeyThenLookScript(ecdsa).starts_with("#!/bin/sh\nKEY='" + ecdsa + "'"));
  const std::string add = AddKeyScript(ecdsa + "\n");
  CHECK(add.starts_with("#!/bin/sh\nKEY='" + ecdsa + "'\n") && add.find('\r') == std::string::npos);
  CHECK(add.find("@@key added") != std::string::npos && add.find("@@look") == std::string::npos);
  CHECK(AddKeyScript("ecdsa-sha2-nistp256 AAAA' ; reboot ; ' sovereign").empty());
  CHECK(AddKeyScript("ecdsa-sha2-nistp384 AAAA sovereign").empty() && AddKeyScript("").empty());
  CHECK(ParseLook("@@key had\n").authorizedKey == "had" && ParseLook("@@key added\n").authorizedKey == "added");

  CHECK(ServerNames(R"({"outbounds":[{"tag":"Hysteria2"},{"tag":"REALITY"},{"type":"direct"}]})") ==
        "Hysteria2, REALITY");
  CHECK(ServerNames("not json").empty() && ServerNames(R"({"outbounds":{}})").empty());
  CHECK(StripAnsi("\x1b[1;32m✓\x1b[0m done\r") == "✓ done");
  CHECK(StripAnsi("\x1b").empty());
  CHECK(ChangeFromBaseLine("  ✓ открыты: SSH (22, 2222) и 443/TCP") ==
        "ufw сброшен и включён: открыты SSH 22, 2222 и 443/TCP, порты протоколов — при их установке");
  CHECK(ChangeFromBaseLine("✓ sing-box 1.12.4") == "поставлен sing-box 1.12.4");
  CHECK(ChangeFromBaseLine("✓ sing-box 1.12.4 уже стоит").empty());
  CHECK(ChangeFromBaseLine("просто строка").empty());
  // packetlab's spare port (4212b03): set, or not and why.
  CHECK(ChangeFromBaseLine("  ✓ запасной порт 2053/tcp: тот же haproxy, ссылки REALITY и AnyTLS и на него") ==
        "haproxy и на запасном 2053/TCP: REALITY и AnyTLS и через него, в ufw открыт");
  CHECK(ChangeFromBaseLine("  ! запасной порт 2053/tcp не поставлен: занят программой nginx. Другой: packetlab "
                           "altport <порт>") == "! запасной порт 2053/TCP не поставлен: занят программой nginx");
  CHECK(ChangeFromBaseLine("! запасной порт 2053/tcp не поставлен") == "! запасной порт 2053/TCP не поставлен");
  CHECK(ChangeFromBaseLine("· запасной порт 2053/tcp").empty());
  // The script installs the very packetlab the look compares with.
  CHECK(InstallScriptV3().find("\nREF=" + std::string(PacketlabRef()) + "\n") != std::string_view::npos);
  CHECK(InstalledProtocols() == (std::vector<std::string>{"packetlab", "script-" + std::to_string(kOwnScriptVersion)}));
  CHECK(PacketlabRef().size() >= 7);
  // The swap: dpkg not asking about the config, out of the ssh session, the version from the line only.
  const std::string_view install = InstallScriptV3();
  CHECK(install.find("CORE=\"${SOV_CORE:-}\"") != std::string_view::npos);
  CHECK(install.find("--force-confold") != std::string_view::npos);
  CHECK(install.find("systemd-run --quiet --unit=sovereign-core") != std::string_view::npos);
  CHECK(install.find("case \"$CORE\" in *[!a-z0-9.-]*)") != std::string_view::npos);
  CHECK(look.find("sbcustom=mieru") != std::string_view::npos);
  // REALITY's sites: held to names before they go anywhere, the client's config out before the change.
  CHECK(install.find("case \"$SITES\" in *[!a-z0-9.:,-]*)") != std::string_view::npos);
  const std::size_t given = install.find("  give \"$w/client.json\"");
  CHECK(given != std::string_view::npos && install.find("if place \"$w\"; then", given) != std::string_view::npos &&
        install.find("if place \"$w\"; then") > given);
}

// The install on the server by itself, ssh following it: the lines, the counting, the way back.
void TestFollow() {
  const std::string_view input = InstallInput();
  const std::string_view script = InstallScriptV3();
  CHECK(input.find('\r') == std::string_view::npos);
  CHECK(input.find(script) != std::string_view::npos);
  // The script goes between the heredoc's two marks, which are nowhere in it.
  CHECK(script.find("SOVEREIGN_INSTALL_END") == std::string_view::npos);
  CHECK(input.find("cat <<'SOVEREIGN_INSTALL_END'\n" + std::string(script) + "SOVEREIGN_INSTALL_END\n") !=
        std::string_view::npos);
  CHECK(input.find("systemd-run --quiet --unit=sovereign-install --collect -p KillMode=process") !=
        std::string_view::npos);
  CHECK(input.find("export -p | grep -E '^export (ADDR|SOV_[A-Z_]+)='") != std::string_view::npos);
  CHECK(input.ends_with(FollowInput()));
  const std::string_view follow = FollowInput();
  CHECK(follow.find("echo \"@@sov run $RUN\"") != std::string_view::npos);
  CHECK(follow.find("echo \"@@sov lost\"") != std::string_view::npos);
  CHECK(follow.find("tail -n \"+$((n + 1))\"") != std::string_view::npos);

  CHECK(RunLine("ADDR=1.2.3.4 SOV_MODS=hy2 sh -s", "0a1b2c3d4e5f6a7b") ==
        "SOV_RUN=0a1b2c3d4e5f6a7b ADDR=1.2.3.4 SOV_MODS=hy2 sh -s");
  CHECK(RunLine("ADDR=1.2.3.4 sh -s", "").empty() && RunLine("ADDR=1.2.3.4 sh -s", "AB").empty());
  CHECK(RunLine("ADDR=1.2.3.4 sh -s", "a;reboot").empty() && RunLine("", "ab").empty());
  CHECK(RunLine("x", std::string(33, 'a')).empty() && !RunLine("x", std::string(32, 'a')).empty());
  // The stop names the run it's for: one left from another run stops nothing.
  CHECK(StopLine("0a1b2c3d4e5f6a7b") == "echo 0a1b2c3d4e5f6a7b >/run/sovereign-install.stop");
  CHECK(StopLine("").empty() && StopLine("a;reboot").empty());
  CHECK(InstallScriptV3().find("[ \"$(cat \"$STOP\" 2>/dev/null)\" = \"$SOV_RUN\" ]") != std::string_view::npos);
  // Taken away only once it's obeyed, not at the start: a stop asked for before that was lost.
  CHECK(InstallScriptV3().find("rm -f \"$STOP\"") == InstallScriptV3().rfind("rm -f \"$STOP\""));
  CHECK(FollowLine("ab12", 37) == "SOV_RUN=ab12 SOV_FROM=37 sh -s");
  CHECK(FollowLine("ab12", -3) == "SOV_RUN=ab12 SOV_FROM=0 sh -s" && FollowLine("a b", 1).empty());

  // The first ssh: the launch's own lines (not counted), then the run's.
  InstallFollow f;
  f.run = "ab12";
  CHECK(ReadFollowLine(f, "an install begun before is still going: waiting for its end"));
  CHECK(f.had == 0 && !f.reached && !f.ever);
  CHECK(!ReadFollowLine(f, "@@sov run ab12\r"));
  CHECK(f.reached && f.ever && f.had == 0);
  CHECK(ReadFollowLine(f, "@@sov step check") && ReadFollowLine(f, "packetlab on the server: again"));
  CHECK(ReadFollowLine(f, "@@sov run ab12"));  // inside the run: its own, whatever it says
  CHECK(f.had == 3);
  // Cut, and back: the same name, on from there.
  f.reached = false;
  CHECK(!ReadFollowLine(f, "@@sov run ab12") && f.reached && f.had == 3);
  CHECK(ReadFollowLine(f, "@@sov step core") && f.had == 4);
  // Another run's name or none: not reached; "lost".
  InstallFollow other;
  other.run = "cd34";
  CHECK(ReadFollowLine(other, "@@sov run ab12") && !other.reached);
  CHECK(!ReadFollowLine(other, "@@sov lost") && other.lost && !other.ever);

  // The launch couldn't: its check fails as the script's would.
  {
    OwnFlow flow = Planned();
    InstallReader reader;
    InstallFollow launch;
    launch.run = "ab12";
    for (const std::string_view line : {"@@sov step check", "@@sov why Нет systemd", "@@sov fail check"}) {
      CHECK(ReadFollowLine(launch, line));
      ReadInstallLine(reader, flow, line, 1100);
    }
    FailInstall(flow, reader, {}, 1101);
    CHECK(!launch.ever && flow.message.starts_with("Нет systemd. На сервере ничего не менялось"));
  }
  // The client's words while cut: under the running step, then taken back.
  {
    OwnFlow flow = Planned();
    InstallReader reader;
    ReadInstallLine(reader, flow, "@@sov step core", 1100);
    const int lines = flow.lines;
    NoteCut(flow, 0, 1101);
    CHECK(flow.lines == lines && flow.tail.back().find("подключаюсь снова") != std::string::npos);
    NoteCut(flow, 2, 1106);
    CHECK(flow.tail.back().find("2-я попытка") != std::string::npos);
    NoteBack(flow, 1110);
    CHECK(flow.tail.back().find("снова на связи") != std::string::npos);
    const UiOwnFlow ui = ScreenOf(flow, Server(), false, false, true, 1111);
    CHECK(AnyRowHas(ui.rows, L"снова на связи"));
    for (int i = 0; i < 6; ++i) {
      NoteCut(flow, i, 1112);
    }
    CHECK(flow.tail.size() == 4);
  }
}

void TestScreens() {
  const OwnServer server = Server();
  OwnFlow flow;
  UiOwnFlow ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(ui.stage == 0 && ui.strip == 0 && !ui.stripFailed);
  CHECK(!ui.rows.empty() && ui.rows[0].title == L"root@203.0.113.7");
  CHECK(ScreenOf(flow, server, false, true, true, 0).rows.size() == 2);  // installed before: said
  CHECK(ui.login == L"root@203.0.113.7");  // ssh's usual port goes unsaid
  OwnServer moved = server;
  moved.sshPort = 2222;
  CHECK(ScreenOf(flow, moved, false, true, true, 0).login == L"root@203.0.113.7 · порт 2222");

  flow.stage = OwnStage::Trust;
  flow.fingerprint = "ED25519 SHA256:q3Vb";
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(ui.strip == 0 && AnyRowHas(ui.rows, L"ED25519 SHA256:q3Vb") && !ui.hostChanged);
  flow.hostChanged = true;
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(ui.hostChanged && ui.rows.size() == 2 && ui.rows[1].mark == static_cast<int>(OwnMark::Fail));

  flow = {};
  flow.stage = OwnStage::Password;
  flow.keysTried = {"id_ed25519", "ключ Sovereign"};
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(AnyRowHas(ui.rows, L"id_ed25519, ключ Sovereign") && ui.message.find(L"никуда не записывается") != std::wstring::npos);

  flow = {};
  flow.stage = OwnStage::Look;
  flow.look = ParseLook(kFresh);
  flow.facts = LookFacts(flow.look, flow, flow.blocked);
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(ui.strip == 1 && ui.canNext && ui.rows.size() == flow.facts.size());
  CHECK(!ScreenOf(flow, server, true, false, true, 0).canNext);  // a subscription
  flow.busy = true;
  CHECK(!ScreenOf(flow, server, false, false, true, 0).canNext);
  flow.busy = false;
  flow.blocked = true;
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(!ui.canNext && !ui.message.empty());

  flow.blocked = false;
  flow.stage = OwnStage::Choose;
  flow.choices = PlanChoices(flow.look);
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(ui.strip == 2 && ui.canInstall && ui.choices.size() == flow.choices.size() && !ui.note.empty());
  CHECK(std::count_if(ui.choices.begin(), ui.choices.end(), [](const UiOwnSwitch& s) { return s.server; }) == 3);
  for (const std::string_view key : {"reality", "hy2", "anytls-reality"}) {
    Choice(flow.choices, key).on = false;
  }
  Choice(flow.choices, "telemt").on = true;
  CHECK(!ScreenOf(flow, server, false, false, true, 0).canInstall);  // MTProxy alone: nothing for the client

  flow = Planned();
  // The client's own step first: the neighbour site found before ssh.
  CHECK(!flow.steps.empty() && flow.steps[0].key == "sni");
  flow.steps[0].mark = OwnMark::Ok;
  flow.steps[0].started = 1001;
  flow.steps[0].ended = 1009;
  flow.steps[0].detail = "из 25 сайтов с TLS 1.3 и h2 в 203.0.113.0/24: shop.example.com";
  InstallReader reader;
  ReadInstallLine(reader, flow, "@@sov step check", 1010);
  ReadInstallLine(reader, flow, "the server says", 1020);
  CHECK(flow.steps[0].mark == OwnMark::Ok);  // a server step doesn't touch it
  flow.message = "Остановить не вышло: сервер не ответил. Установка идёт дальше";
  ui = ScreenOf(flow, server, false, false, true, 1050);
  CHECK(!ui.stopAsked && ui.message.starts_with(L"Остановить не вышло"));
  flow.message.clear();
  flow.stopAsked = true;
  ui = ScreenOf(flow, server, false, false, true, 1050);
  CHECK(ui.strip == 3 && ui.stopAsked && ui.rows.size() == flow.steps.size());
  CHECK(ui.rows.size() > 1 && ui.rows[0].mark == static_cast<int>(OwnMark::Ok) &&
        ui.rows[0].detail.find(L"shop.example.com") != std::wstring::npos);
  CHECK(ui.rows[1].mark == static_cast<int>(OwnMark::Running) && ui.rows[1].detail == L"the server says" &&
        ui.rows[1].value == L"0:40");
  CHECK(ui.logHead == L"Журнал сервера · 1 строка, последняя 30 с назад" && ui.log == L"the server says");

  flow = {};
  flow.stage = OwnStage::Failed;
  flow.entering = true;
  flow.message = "ssh: connect to host 203.0.113.7 port 22: Connection timed out";
  ui = ScreenOf(flow, server, false, false, true, 0);
  CHECK(ui.strip == 0 && ui.stripFailed && ui.entering && AnyRowHas(ui.rows, L"Connection timed out"));
}

void TestClock() {
  CHECK(Clock(0) == "0:00");
  CHECK(Clock(192) == "3:12");
  CHECK(Clock(3725) == "1:02:05");
  CHECK(Clock(-5) == "0:00");
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestParseLook();
    TestLookFacts();
    TestPlan();
    TestCore();
    TestSites();
    TestWayBack();
    TestInstallLines();
    TestInstallEnds();
    TestAuthLog();
    TestHostKey();
    TestScripts();
    TestFollow();
    TestScreens();
    TestClock();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}

