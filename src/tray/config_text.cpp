#include "config_text.h"

#include "config_sync.h"
#include "subscription.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <utility>

namespace sovereign::tray {
namespace {

constexpr std::size_t kNone = std::string_view::npos;

bool IsDigit(char c) { return c >= '0' && c <= '9'; }

bool IsWordByte(char c) {
  return IsDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '+' || c == '-' ||
         c == '.';
}

bool IsSpace(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

// What a complete token can start a value with.
bool StartsValue(char c) { return c == '"' || c == '{' || c == '[' || c == '-' || IsDigit(c) || c == 't' || c == 'f' || c == 'n'; }

// The check failed at byte `at`: its line and its column in UTF-16 units.
ConfigTextCheck Fail(std::string_view text, std::size_t at, std::wstring error) {
  at = std::min(at, text.size());
  std::size_t line = 1;
  std::size_t start = 0;
  for (std::size_t i = 0; i < at; ++i) {
    if (text[i] == '\n') {
      ++line;
      start = i + 1;
    }
  }
  std::size_t column = 1;
  for (std::size_t i = start; i < at; ++i) {
    const auto byte = static_cast<unsigned char>(text[i]);
    if ((byte & 0xC0) != 0x80) {
      column += byte >= 0xF0 ? 2 : 1;  // beyond the BMP: a surrogate pair
    }
  }
  return {.ok = false, .line = line, .column = column, .error = std::move(error)};
}

// Where the token whose last byte is `last` begins: a string's opening quote,
// a number's or a word's first byte; a bracket is its own.
std::size_t TokenStart(std::string_view text, std::size_t last) {
  if (last >= text.size()) {
    return text.size();
  }
  if (text[last] == '"') {
    for (std::size_t i = last; i-- > 0;) {
      if (text[i] == '\n') {
        return i + 1;
      }
      if (text[i] == '"') {
        std::size_t j = i;  // the backslashes right before it: an even count leaves it unescaped
        while (j > 0 && text[j - 1] == '\\') {
          --j;
        }
        if ((i - j) % 2 == 0) {
          return i;
        }
      }
    }
    return 0;
  }
  if (!IsWordByte(text[last])) {
    return last;
  }
  std::size_t start = last;
  while (start > 0 && IsWordByte(text[start - 1])) {
    --start;
  }
  return start;
}

// The first byte of the word `at` stopped in (`tru e`: at the space - the 't').
std::size_t WordStart(std::string_view text, std::size_t at) {
  if (at >= text.size()) {
    return text.size();
  }
  std::size_t start = at;
  while (start > 0 && IsWordByte(text[start - 1])) {
    --start;
  }
  return start;
}

// The last byte before `before` that isn't whitespace; kNone if none.
std::size_t PrevNonSpace(std::string_view text, std::size_t before) {
  for (std::size_t i = std::min(before, text.size()); i-- > 0;) {
    if (!IsSpace(text[i])) {
      return i;
    }
  }
  return kNone;
}

bool Has(std::string_view what, std::string_view part) { return what.find(part) != kNone; }

// nlohmann's parse_error, in the user's words, at its place. Its message:
// "syntax error while parsing <context> - <unexpected token | the lexer's
// error; last read: '...'>; expected <token>" (detail/input/parser.hpp).
ConfigTextCheck Explain(std::string_view text, const nlohmann::json::parse_error& e) {
  const std::string_view what = e.what();
  // byte: 1-based, the last one read - the end of the token it stopped at
  // (the text's size + 1 at the end of input).
  const std::size_t last = e.byte == 0 ? 0 : std::min<std::size_t>(e.byte - 1, text.size());
  const std::size_t read = what.find("; last read: ");
  const bool endExpected = what.ends_with("; expected end of input");
  if (read != kNone) {
    // The lexer's: what's before "last read" is ours; after it, the user's text.
    const std::string_view head = what.substr(0, read);
    if (Has(head, "missing closing quote")) {
      return Fail(text, text.size(), L"Строка не закрыта кавычкой");
    }
    if (Has(head, "U+000A")) {
      return Fail(text, last, L"Строка не закрыта кавычкой до конца строки");
    }
    if (Has(head, "U+0009")) {
      return Fail(text, last, L"Табуляция внутри строки: пиши \\t");
    }
    if (Has(head, "control character")) {
      return Fail(text, last, L"Невидимый управляющий символ внутри строки");
    }
    if (Has(head, "after backslash")) {
      return Fail(text, last, L"После \\ в строке может быть только \" \\ / b f n r t u; сам \\ пиши как \\\\");
    }
    if (Has(head, "must be followed by 4 hex digits")) {
      return Fail(text, last, L"После \\u нужны четыре шестнадцатеричные цифры");
    }
    if (Has(head, "surrogate")) {
      return Fail(text, last, L"Неверная пара \\u-кодов (суррогаты)");
    }
    if (Has(head, "UTF-8")) {
      return Fail(text, last, L"Неверный UTF-8 внутри строки");
    }
    if (Has(head, "invalid comment")) {
      return Fail(text, last, L"Комментарии в конфиге не поддерживаются: убери // и /* */");
    }
    if (Has(head, "invalid BOM")) {
      return Fail(text, 0, L"Испорченная метка BOM в начале");
    }
    if (Has(head, "invalid number")) {
      return Fail(text, WordStart(text, last), L"Неверное число");
    }
    const char c = last < text.size() ? text[last] : '\0';
    if (c == '/') {
      return Fail(text, last, L"Комментарии в конфиге не поддерживаются: убери // и /* */");
    }
    if (c == '\'') {
      return Fail(text, last, L"Строки и имена полей — в двойных кавычках \"…\", не в одинарных");
    }
    const std::size_t word = WordStart(text, last);
    if (Has(head, "while parsing object key")) {
      return Fail(text, word, L"Имя поля пишется в двойных кавычках: \"имя\"");
    }
    if (endExpected) {
      return Fail(text, word, L"После конца JSON ещё текст: выше лишняя } или ]?");
    }
    return Fail(text, word, L"Неизвестное слово: ожидались \"строка\", число, true, false или null");
  }

  if (Has(what, "unexpected end of input")) {
    return Fail(text, text.size(), L"Текст оборвался: не хватает закрывающей } или ]");
  }
  const std::size_t start = TokenStart(text, last);
  if (endExpected) {
    return Fail(text, start, L"После конца JSON ещё текст: выше лишняя } или ]?");
  }
  const std::size_t before = PrevNonSpace(text, start);
  const bool afterComma = before != kNone && text[before] == ',';
  const bool valueNext = start < text.size() && StartsValue(text[start]);
  if (Has(what, "while parsing object key")) {
    if (afterComma && Has(what, "unexpected '}'")) {
      return Fail(text, before, L"Лишняя запятая перед }");
    }
    return Fail(text, start, L"Имя поля пишется в двойных кавычках: \"имя\"");
  }
  if (Has(what, "while parsing object separator")) {
    return Fail(text, start, L"После имени поля нужно двоеточие");
  }
  if (Has(what, "while parsing object - ")) {
    if (valueNext && before != kNone) {
      return Fail(text, before + 1, L"Не хватает запятой между полями");
    }
    return Fail(text, start, L"Ожидалась запятая или }");
  }
  if (Has(what, "while parsing array - ")) {
    if (valueNext && before != kNone) {
      return Fail(text, before + 1, L"Не хватает запятой между элементами");
    }
    return Fail(text, start, L"Ожидалась запятая или ]");
  }
  if (afterComma && Has(what, "unexpected ']'")) {
    return Fail(text, before, L"Лишняя запятая перед ]");
  }
  return Fail(text, start, L"Ожидалось значение: \"строка\", число, true, false, null, { или [");
}

std::optional<int> Digits(std::wstring_view text, std::size_t at, std::size_t count) {
  int value = 0;
  for (std::size_t i = at; i < at + count; ++i) {
    if (text[i] < L'0' || text[i] > L'9') {
      return std::nullopt;
    }
    value = value * 10 + (text[i] - L'0');
  }
  return value;
}

}  // namespace

ConfigTextCheck CheckConfigText(std::string_view text) {
  if (text.size() > kMaxSubscriptionBytes) {
    return {.error = L"Конфиг больше 4 МБ — столько клиент не примет"};
  }
  const std::size_t first = std::find_if_not(text.begin(), text.end(), IsSpace) - text.begin();
  if (first == text.size()) {
    return {.error = L"Конфиг пуст: нужен объект { … } с outbounds"};
  }
  if (NestingDepth(text) > kMaxConfigDepth) {
    return {.error = L"Вложенность глубже 64 уровней — это не конфиг"};
  }
  nlohmann::json json;
  try {
    json = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/true, /*ignore_comments=*/false);
  } catch (const nlohmann::json::parse_error& e) {
    return Explain(text, e);
  } catch (const nlohmann::json::exception&) {
    return {.error = L"Ошибка в JSON"};
  }
  if (!json.is_object()) {
    return Fail(text, first, L"Конфиг — это объект: { … }");
  }
  const auto outbounds = json.find("outbounds");
  if (outbounds == json.end() || !outbounds->is_array() || outbounds->empty()) {
    return {.error = L"Нет серверов: \"outbounds\" пуст или не задан"};
  }
  return {.ok = true, .error = {}};
}

std::string ReadableConfig(std::string_view text) {
  const auto lines = static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n')) + 1;
  if (text.size() / lines <= kSqueezedLine || NestingDepth(text) > kMaxConfigDepth) {
    return std::string(text);
  }
  const auto json = nlohmann::ordered_json::parse(text, nullptr, /*allow_exceptions=*/false);
  if (json.is_discarded()) {
    return std::string(text);
  }
  return json.dump(2, ' ', /*ensure_ascii=*/false, nlohmann::ordered_json::error_handler_t::replace) + '\n';
}

std::optional<std::int64_t> HistoryTime(std::wstring_view fileName) {
  // YYYYMMDD-HHMMSS-mmm.json
  if (fileName.size() != 24 || fileName[8] != L'-' || fileName[15] != L'-' || fileName.substr(19) != L".json") {
    return std::nullopt;
  }
  const auto year = Digits(fileName, 0, 4);
  const auto month = Digits(fileName, 4, 2);
  const auto day = Digits(fileName, 6, 2);
  const auto hour = Digits(fileName, 9, 2);
  const auto minute = Digits(fileName, 11, 2);
  const auto second = Digits(fileName, 13, 2);
  if (!year || !month || !day || !hour || !minute || !second || !Digits(fileName, 16, 3)) {
    return std::nullopt;
  }
  const std::chrono::year_month_day date{std::chrono::year(*year), std::chrono::month(static_cast<unsigned>(*month)),
                                         std::chrono::day(static_cast<unsigned>(*day))};
  if (!date.ok() || *hour > 23 || *minute > 59 || *second > 60) {
    return std::nullopt;
  }
  const std::chrono::sys_seconds when = std::chrono::sys_days(date) + std::chrono::hours(*hour) +
                                        std::chrono::minutes(*minute) + std::chrono::seconds(*second);
  return when.time_since_epoch().count();
}

}  // namespace sovereign::tray
