#pragma once

// windows.h's min/max macros break std::min/max.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "ui_content.h"

struct IDropTarget;

namespace sovereign::tray {

// The tray's window: compact, one screen for every day - the state and speed
// at the top, tiles into the subscription, the apps, the log and the
// settings, and a bar at the bottom with the switch and the server in use
// (which opens the servers); those pages open in its place, back with the
// arrow or Esc. Drawn with Direct2D/DirectWrite in DIPs, in ui_style.h's
// palette.
//
// A click on the tray icon shows it in the corner by the notification area
// (Toggle); closing it only hides it - the tray keeps running. Tab and
// Shift+Tab move the focus, Enter or Space activate, Ctrl+1..5 switch pages.
// UI thread only.
class MainWindow {
 public:
  using CommandHandler = std::function<void(UiCommand command, const UiArgs& args)>;

  MainWindow(HINSTANCE instance, CommandHandler onCommand);
  ~MainWindow();
  MainWindow(const MainWindow&) = delete;
  MainWindow& operator=(const MainWindow&) = delete;
  MainWindow(MainWindow&&) = delete;
  MainWindow& operator=(MainWindow&&) = delete;

  // Shows the window on `place` - a page, or a stop of the settings' road - and brings it to the front.
  void Show(UiPlace place);
  // The same with the page of the configuration `id` (UiProfile::id).
  void ShowProfile(const std::string& id);
  void Hide();
  // The tray icon's click: hides the window if it's in front, else shows it
  // (on the overview, unless it was open behind others).
  void Toggle();
  bool IsVisible() const;
  bool ShowsSettings() const;  // the settings' page in sight
  // New content; repaints if visible.
  void Update(const UiContent& content);

  // Typing in place: an edit box over an item of the page shown - the one
  // whose command is `anchor` with `index` (for RenameProfile: the page's
  // title) - holding `initial`. Enter, or clicking elsewhere, sends `onEnter`
  // with the text in UiArgs::text and the same index; Esc drops it.
  void EditInPlace(UiCommand anchor, int index, UiCommand onEnter, const std::wstring& initial, bool digitsOnly);

  // The Config page of the configuration at `index` (shown first if hidden),
  // its text `text` in an editor over it. With asChange, `text` replaces
  // what's in the editor as one undoable change, unsaved, with `note` saying
  // where it's from ("Версия от …"). "Сохранить" (Ctrl+S) checks the text and
  // sends SaveConfigText with it in UiArgs::text; the editor counts it saved
  // once the configuration's configSaves grows, unsaved again with its
  // configError. Leaving the page with the text unsaved asks first.
  void EditConfig(int index, const std::wstring& text, const std::wstring& note, bool asChange);

  // Asks `question` on a dark card over the page (shown first if hidden), in
  // place of a MessageBox: the page under it takes no clicks or keys until
  // it's answered. Its yes button, or Enter, calls onYes; no, Esc or the
  // window hidden drop it. A new question replaces one still open. With
  // question.other set, a button for it too: onOther runs on that one.
  void Ask(UiQuestion question, std::function<void()> onYes, std::function<void()> onOther = {});

  // The same with a calendar (question.calendar) under the title: yes, or
  // Enter, calls onDate with the day chosen; onOther is the other button's.
  void AskDate(UiQuestion question, std::function<void(const UiCalendar&)> onDate, std::function<void()> onOther = {});

  // The same with a password's field, or two (question.secret): yes, or
  // Enter, calls onPassword with what's typed once it's long enough and, of
  // two, the same in both - till then the card stays and says what's wrong.
  // The window's own copies are wiped; what onPassword keeps is its own to wipe.
  void AskPassword(UiQuestion question, std::function<void(const std::wstring&)> onPassword);

  // The log page's lines: all of them, or new ones at the bottom.
  void SetLogs(const std::vector<std::wstring>& lines);
  void AppendLogs(const std::vector<std::wstring>& lines);

  // What takes the files dragged over it (program_drop.h) - for tests/ui.
  IDropTarget* DropTarget() const;
  // Whether it holds the video card: hidden for a minute, it has given it back - for tests/ui.
  bool HoldsDevice() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Draws `page` with `content` into a PNG of `width` x `height` pixels at
// `dpi`, with no window - for tests/ui's snapshots, which let a change to the
// window be looked at without a desktop. `logs` are the log page's lines;
// `tipFor`, if any: the tip shown is the first item's whose tip starts so;
// "edit:" and a way's words: that line typed over; "vitrine:" and a script
// ("off@0,starting!@1,on@4;4.3" - states at seconds, "!" a click on the
// glass, then the moment drawn): the connect case mid-motion. The log page
// has a server's trouble selected, its card under the list; "select:site"
// a site's instead. On the Config
// page `logs` are the config's lines (the first configuration's), and
// "dirty", "saved" or "note:<which>" its editor's state. "road:hover:DNS"
// ("press", "focus"): that stop of the settings' road under the hand;
// "road:slide:DNS": the light half the way from it to the one picked.
// Throws on failure, and if no tip starts so.
void RenderMainWindowSnapshot(const UiContent& content, UiPage page, const std::vector<std::wstring>& logs,
                              UINT width, UINT height, float dpi, const std::wstring& pngPath,
                              std::wstring_view tipFor = {});

// page's layout in a client area of width x height DIPs as text, an item
// a line, marked where text needs more room than it has or clickable items
// overlap - for tests/ui's layout check.
std::wstring DescribeMainWindowLayout(const UiContent& content, UiPage page, float width, float height);

// The option a click on the item whose tip starts with `tipFor` picks (SetProtocol:
// its target, else its index); -1 where it picks none (a hint, another command) -
// for tests/ui. Throws if no tip starts so.
int MainWindowClickOption(const UiContent& content, UiPage page, float width, float height, std::wstring_view tipFor);

}  // namespace sovereign::tray
