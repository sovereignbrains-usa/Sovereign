# ui-snapshot: the main window's pages drawn into PNGs with sample content
# (no desktop needed). As a test it proves every page lays out and draws
# without failing; CI keeps the pictures as the ui-snapshots artifact.

# tray.rc: the flags sprite the window draws.
add_executable(ui-snapshot ui_snapshot.cpp "${CMAKE_SOURCE_DIR}/src/tray/tray.rc")
target_link_libraries(ui-snapshot PRIVATE sovereign_tray_ui)
sovereign_copy_asan_runtime(ui-snapshot)
add_test(NAME ui-snapshot COMMAND ui-snapshot "${CMAKE_CURRENT_BINARY_DIR}/snapshots")
# Typing a configuration's name in place, in the real window (a desktop: CI,
# or SOVEREIGN_DESKTOP_TESTS=1 - else it says it's skipped).
add_test(NAME ui-edit-in-place COMMAND ui-snapshot --edit-test)
# A question over the real window (MainWindow::Ask) answered by keys and
# clicks, the page under it taking none (a desktop, as above).
add_test(NAME ui-ask COMMAND ui-snapshot --ask-test)
# The settings file's password typed into the question over the real window: a short one, two that differ, then one
# taken; Esc hands over none (a desktop, as above).
add_test(NAME ui-password COMMAND ui-snapshot --password-test)
# Every page's layout as text: no clickable items overlapping, nothing past
# the window's edge, at the default width and the narrowest.
add_test(NAME ui-layout COMMAND ui-snapshot --layout-test "${CMAKE_CURRENT_BINARY_DIR}/layout")
# A tip over a title bar key, shown on the overview whose live traffic redraws
# without pause (a desktop, as above).
add_test(NAME ui-tip COMMAND ui-snapshot --tip-test)
# The overview's frames stop while another window covers all of it, and go on after (a desktop, as above).
add_test(NAME ui-cover COMMAND ui-snapshot --cover-test)
# The window closed gives the video card back, and opened again draws the same (a desktop, as above).
add_test(NAME ui-rest COMMAND ui-snapshot --rest-test)
# A fold opening under the window that shows it: a frame between the folded and
# the open one, then the frames stop (a desktop, as above).
add_test(NAME ui-fold COMMAND ui-snapshot --fold-test)
# A site asked about riding the settings' road in the window that shows it: its answer only
# once it's there, then the frames stop; Esc takes the answer away (a desktop, as above).
add_test(NAME ui-trip COMMAND ui-snapshot --trip-test)
# A chip of "Маршруты" dragged to another way in the window that shows it: asked for once, home if let go
# elsewhere, the frames stop once it's there; the other mode's scheme comes in a move (a desktop, as above).
add_test(NAME ui-drag COMMAND ui-snapshot --drag-test)
# A program brought from Explorer over the window, as OLE brings it: a way takes it, its own way and a file that's
# no program don't, the search well asks of it (a desktop, as above).
add_test(NAME ui-drop COMMAND ui-snapshot --drop-test)
# A configuration's "Конфиг" page: its text in the editor, Ctrl+S on broken JSON
# keeps it and shows where, on a config hands it over (a desktop, as above).
add_test(NAME ui-config COMMAND ui-snapshot --config-test)
