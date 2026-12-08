// The config editor's rules: where a typed config.json breaks and why, a
// minified one laid out, a history file's time (src/tray/config_text.h).

#include <chrono>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>

#include "check.h"
#include "config_text.h"

namespace {

using namespace sovereign::tray;

bool Says(const ConfigTextCheck& check, std::wstring_view part) {
  return !check.ok && check.error.find(part) != std::wstring::npos;
}

bool At(const ConfigTextCheck& check, std::size_t line, std::size_t column) {
  return check.line == line && check.column == column;
}

void TestAGoodConfig() {
  const auto check = CheckConfigText("{\n  \"outbounds\": [{\"type\": \"direct\"}]\n}\n");
  CHECK(check.ok);
  CHECK(check.error.empty());
  CHECK(check.line == 0);
}

void TestNotAConfig() {
  CHECK(Says(CheckConfigText(""), L"пуст"));
  CHECK(Says(CheckConfigText("  \n "), L"пуст"));
  const auto list = CheckConfigText("\n[1]");
  CHECK(Says(list, L"объект"));
  CHECK(At(list, 2, 1));
  const auto none = CheckConfigText("{}");
  CHECK(Says(none, L"outbounds"));
  CHECK(none.line == 0);
  CHECK(Says(CheckConfigText("{\"outbounds\": []}"), L"outbounds"));
  CHECK(Says(CheckConfigText("{\"outbounds\": {}}"), L"outbounds"));
  CHECK(Says(CheckConfigText(std::string(70, '[') + std::string(70, ']')), L"64"));
}

void TestCommas() {
  const auto object = CheckConfigText("{\n  \"outbounds\": [],\n  \"a\": 1,\n}");
  CHECK(Says(object, L"Лишняя запятая перед }"));
  CHECK(At(object, 3, 9));  // on the comma
  const auto array = CheckConfigText("{\"outbounds\": [1,]}");
  CHECK(Says(array, L"Лишняя запятая перед ]"));
  CHECK(At(array, 1, 17));
  const auto fields = CheckConfigText("{\n  \"a\": 1\n  \"b\": 2\n}");
  CHECK(Says(fields, L"Не хватает запятой между полями"));
  CHECK(At(fields, 2, 9));  // right after the 1, where it goes
  const auto items = CheckConfigText("{\"outbounds\": [1 2]}");
  CHECK(Says(items, L"Не хватает запятой между элементами"));
  CHECK(At(items, 1, 17));
  const auto objects = CheckConfigText("{\"outbounds\": [{} {}]}");
  CHECK(Says(objects, L"Не хватает запятой между элементами"));
  CHECK(At(objects, 1, 18));
  CHECK(Says(CheckConfigText("{\"a\": 1 :}"), L"запятая или }"));
}

void TestNamesAndValues() {
  const auto colon = CheckConfigText("{\"a\" 1}");
  CHECK(Says(colon, L"двоеточие"));
  CHECK(At(colon, 1, 6));
  const auto bare = CheckConfigText("{outbounds: []}");
  CHECK(Says(bare, L"Имя поля пишется в двойных кавычках"));
  CHECK(At(bare, 1, 2));
  const auto number = CheckConfigText("{1: 2}");
  CHECK(Says(number, L"Имя поля пишется в двойных кавычках"));
  const auto single = CheckConfigText("{\"a\": 'x'}");
  CHECK(Says(single, L"одинарных"));
  CHECK(At(single, 1, 7));
  const auto word = CheckConfigText("{\"a\": tru}");
  CHECK(Says(word, L"Неизвестное слово"));
  CHECK(At(word, 1, 7));
  const auto missing = CheckConfigText("{\"a\": }");
  CHECK(Says(missing, L"Ожидалось значение"));
  CHECK(At(missing, 1, 7));
  const auto minus = CheckConfigText("{\"a\": -x}");
  CHECK(Says(minus, L"Неверное число"));
  CHECK(At(minus, 1, 7));
}

void TestStrings() {
  const auto open = CheckConfigText("{\"a\": \"abc\n}");
  CHECK(Says(open, L"не закрыта кавычкой"));
  CHECK(At(open, 1, 11));
  CHECK(Says(CheckConfigText("{\"a\": \"abc"), L"не закрыта кавычкой"));
  CHECK(Says(CheckConfigText("{\"a\": \"x\ty\"}"), L"Табуляция"));
  CHECK(Says(CheckConfigText("{\"path\": \"C:\\Users\"}"), L"После \\"));
  CHECK(Says(CheckConfigText("{\"a\": \"\\u12\"}"), L"\\u"));
}

void TestTheEnds() {
  const auto cut = CheckConfigText("{\"outbounds\": [");
  CHECK(Says(cut, L"оборвался"));
  CHECK(At(cut, 1, 16));
  const auto extra = CheckConfigText("{\"outbounds\": [1]}}");
  CHECK(Says(extra, L"После конца JSON"));
  CHECK(At(extra, 1, 19));
  CHECK(Says(CheckConfigText("{\"outbounds\": [1]} x"), L"После конца JSON"));
  const auto comment = CheckConfigText("{\n  // hi\n  \"a\": 1}");
  CHECK(Says(comment, L"Комментарии"));
  CHECK(At(comment, 2, 3));
  CHECK(Says(CheckConfigText("{\"a\": 1 /* x */}"), L"Комментарии"));
}

void TestColumnsAsTheEditorCounts() {
  // UTF-16 units: Cyrillic is one each, an emoji two.
  const auto cyrillic = CheckConfigText("{\"имя\": 1 \"b\": 2}");
  CHECK(Says(cyrillic, L"запятой"));
  CHECK(At(cyrillic, 1, 10));
  const auto emoji = CheckConfigText("{\"\xF0\x9F\x98\x80\": 1 \"b\": 2}");
  CHECK(At(emoji, 1, 9));
}

void TestReadable() {
  std::string squeezed = "{\"z\":1,\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}],\"a\":\"";
  squeezed += std::string(200, 'x') + "\"}";
  const std::string laid = ReadableConfig(squeezed);
  CHECK(laid.starts_with("{\n  \"z\": 1,\n  \"outbounds\": [\n"));
  CHECK(laid.find("\"z\"") < laid.find("\"a\""));  // the fields keep their order
  CHECK(laid.ends_with("}\n"));
  CHECK(CheckConfigText(laid).ok);
  const std::string pretty = "{\n  \"outbounds\": [\n    {\"type\": \"direct\"}\n  ]\n}\n";
  CHECK(ReadableConfig(pretty) == pretty);
  const std::string broken = "{\"outbounds\": [" + std::string(400, ' ');
  CHECK(ReadableConfig(broken) == broken);
  CHECK(ReadableConfig("").empty());
}

void TestHistoryTime() {
  using namespace std::chrono;
  const sys_seconds expected = sys_days(year(2026) / December / 8) + hours(14) + minutes(30) + seconds(5);
  CHECK(HistoryTime(L"20261208-143005-123.json") == expected.time_since_epoch().count());
  CHECK(!HistoryTime(L"20261308-143005-123.json"));  // month 13
  CHECK(!HistoryTime(L"20261208-243005-123.json"));
  CHECK(!HistoryTime(L"20261208-143005-123.txt"));
  CHECK(!HistoryTime(L"2026120a-143005-123.json"));
  CHECK(!HistoryTime(L"config.json"));
  CHECK(!HistoryTime(L""));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape)
  try {
    TestAGoodConfig();
    TestNotAConfig();
    TestCommas();
    TestNamesAndValues();
    TestStrings();
    TestTheEnds();
    TestColumnsAsTheEditorCounts();
    TestReadable();
    TestHistoryTime();
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
