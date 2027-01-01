# tray.rc: the app icon.
enable_language(RC)

# The tray's decisions, apart from Win32 - linked by the tray and by
# tests/unit (tray_model_test, subscription_test, app_rules_test,
# protocol_choice_test, log_lines_test, delays_test, way_trace_test, dns_times_test, dns_fallback_test,
# network_watch_test, way_history_test,
# update_test, web_address_test, config_sync_test, exit_ip_test, log_level_test, share_links_test,
# import_formats_test, qr_codes_test, profiles_test, effective_config_test,
# log_events_test, config_text_test, sni_scan_test).
add_library(sovereign_tray_lib STATIC
  tray_model.cpp
  tray_model.h
  errand.h
  subscription.cpp
  subscription.h
  web_address.cpp
  web_address.h
  app_rules.cpp
  app_rules.h
  protocol_choice.cpp
  protocol_choice.h
  log_lines.cpp
  log_lines.h
  log_events.cpp
  log_events.h
  config_text.cpp
  config_text.h
  cache_file.cpp
  cache_file.h
  effective_config.cpp
  effective_config.h
  delays.cpp
  delays.h
  way_trace.cpp
  way_trace.h
  dns_times.cpp
  dns_times.h
  dns_fallback.cpp
  dns_fallback.h
  network_watch.h
  way_history.cpp
  way_history.h
  update.cpp
  update.h
  config_sync.cpp
  config_sync.h
  exit_ip.cpp
  exit_ip.h
  log_level.cpp
  log_level.h
  share_links.cpp
  share_links.h
  profiles.cpp
  profiles.h
  combine.cpp
  combine.h
  routing.cpp
  routing.h
  diagnostics.cpp
  diagnostics.h
  support_report.cpp
  support_report.h
  problem_report.cpp
  problem_report.h
  lan.cpp
  lan.h
  other_vpn.cpp
  other_vpn.h
  import_formats.cpp
  import_formats.h
  server_check.cpp
  server_check.h
  qr_codes.cpp
  qr_codes.h
  flags.h
  warp.cpp
  warp.h
  warp_watch.cpp
  warp_watch.h
  relay.cpp
  relay.h
  x25519.cpp
  x25519.h
  ssh_probe.cpp
  ssh_probe.h
  ssh_wire.cpp
  ssh_wire.h
  own_flow.cpp
  own_flow.h
  sni_scan.cpp
  sni_scan.h
  autostart_command.cpp
  autostart_command.h
)
target_include_directories(sovereign_tray_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(sovereign_tray_lib PUBLIC sovereign_common PRIVATE ZXing::ZXing yaml-cpp::yaml-cpp normaliz)

# The window, drawn with Direct2D - linked by
# the tray and by tests/ui's snapshot tool.
add_library(sovereign_tray_ui STATIC
  main_window.cpp
  main_window.h
  program_drop.cpp
  program_drop.h
  vitrine.cpp
  vitrine.h
  icons.cpp
  icons.h
  ui_content.h
  ui_style.h
)
target_include_directories(sovereign_tray_ui PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(sovereign_tray_ui PUBLIC sovereign_tray_capture sovereign_tray_lib sovereign_common user32 gdi32 comctl32 ole32 shell32 shlwapi d2d1 dxguid dwrite dwmapi shcore windowscodecs uxtheme)

# The clipboard, and pictures to read QR codes from: the clipboard's, image files
# (WIC), the screen - linked by the tray, its window and tests/unit's capture test.
add_library(sovereign_tray_capture STATIC
  capture.cpp
  capture.h
  clipboard.cpp
  clipboard.h
)
target_include_directories(sovereign_tray_capture PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(sovereign_tray_capture PUBLIC sovereign_tray_lib sovereign_common user32 gdi32 shell32 shlwapi ole32 windowscodecs)

# The tray's files in %LOCALAPPDATA%\Sovereign (settings, profiles) - linked by
# the tray and by tests/unit's settings test.
add_library(sovereign_tray_settings STATIC
  settings.cpp
  settings.h
  settings_file.cpp
  settings_file.h
)
target_include_directories(sovereign_tray_settings PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(sovereign_tray_settings PUBLIC sovereign_tray_lib sovereign_common crypt32 bcrypt)

# The tray's requests over the network: subscriptions, downloads, the checks;
# the devices of the local network (lan.h) - linked by the tray and by
# tests/unit's diagnose-probe.
add_library(sovereign_tray_net STATIC
  fetch.cpp
  fetch.h
  updater.cpp
  updater.h
  diagnose.cpp
  diagnose.h
  lan_devices.cpp
  other_vpn_win.cpp
  ssh_run.cpp
  ssh_run.h
  ssh_agent.cpp
  ssh_agent.h
  sni_scan_win.cpp
  warp_register.cpp
  warp_register.h
)
target_include_directories(sovereign_tray_net PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(sovereign_tray_net PUBLIC sovereign_tray_lib sovereign_tray_settings sovereign_common winhttp iphlpapi ws2_32 dnsapi shell32 ncrypt bcrypt advapi32 secur32 crypt32)

add_executable(sovereign-tray WIN32
  main.cpp
  autostart.cpp
  autostart.h
  location.cpp
  location.h
  pipe_client.cpp
  pipe_client.h
  resource.h
  tray.rc
)

# The tray's User-Agent names the core it drives: the pinned sing-box version
# (same file the service's gocore build reads).
file(STRINGS "${CMAKE_SOURCE_DIR}/tools/codegen/sing-box.version" SOVEREIGN_TRAY_SINGBOX_TAG LIMIT_COUNT 1)
string(REGEX REPLACE "^v" "" SOVEREIGN_TRAY_SINGBOX_VERSION "${SOVEREIGN_TRAY_SINGBOX_TAG}")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/tools/codegen/sing-box.version")
target_compile_definitions(sovereign-tray PRIVATE "SOVEREIGN_SINGBOX_VERSION_W=L\"${SOVEREIGN_TRAY_SINGBOX_VERSION}\""
                                                  "SOVEREIGN_VERSION_W=L\"${SOVEREIGN_VERSION}\"")
# The same version is what "Свой сервер" brings the server's sing-box up to (own_flow.cpp).
target_compile_definitions(sovereign_tray_lib PRIVATE "SOVEREIGN_SINGBOX_VERSION=\"${SOVEREIGN_TRAY_SINGBOX_VERSION}\"")

# main.cpp is past the 65,279 sections a plain object file holds.
if(MSVC)
  set_source_files_properties(main.cpp PROPERTIES COMPILE_OPTIONS -bigobj)
endif()
target_link_libraries(sovereign-tray PRIVATE sovereign_tray_ui sovereign_tray_capture sovereign_tray_settings sovereign_tray_net sovereign_tray_lib sovereign_common shell32 user32 gdi32 winhttp iphlpapi ole32 uuid ws2_32 dnsapi advapi32)
sovereign_copy_asan_runtime(sovereign-tray)
