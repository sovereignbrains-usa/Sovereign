# Unit tests for the service's platform-independent pieces (sovereign_service_lib):
# no DLL, no pipe, no SCM — the control protocol runs against a fake ICore.

add_executable(unit-log-ring log_ring_test.cpp check.h)
target_link_libraries(unit-log-ring PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-log-ring)
add_test(NAME unit-log-ring COMMAND unit-log-ring)

add_executable(unit-kill-switch kill_switch_test.cpp check.h)
target_link_libraries(unit-kill-switch PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-kill-switch)
add_test(NAME unit-kill-switch COMMAND unit-kill-switch)

# The config the service keeps for boot, on disk (DPAPI, its own ACL): Windows
# only - the tsan job builds control_test with a fake store instead.
add_executable(unit-boot-store boot_store_test.cpp check.h)
target_link_libraries(unit-boot-store PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-boot-store)
add_test(NAME unit-boot-store COMMAND unit-boot-store)

# The service's folder closed to other users, on a folder of the test's own.
# With an administrator's rights (CI) another user's files in it, too.
add_executable(unit-data-folder data_folder_test.cpp check.h)
target_link_libraries(unit-data-folder PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-data-folder)
add_test(NAME unit-data-folder COMMAND unit-data-folder)

# The tray's files sealed by the service (seal.h) - the real DPAPI, as the
# test's user: Windows only, control_test drives seal/unseal with a fake.
add_executable(unit-seal seal_test.cpp check.h)
target_link_libraries(unit-seal PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-seal)
add_test(NAME unit-seal COMMAND unit-seal)

add_executable(unit-control control_test.cpp check.h)
target_link_libraries(unit-control PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-control)
add_test(NAME unit-control COMMAND unit-control)

# What the flight recorder leaves out (poll_filter.h).
add_executable(unit-poll-filter poll_filter_test.cpp check.h)
target_link_libraries(unit-poll-filter PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-poll-filter)
add_test(NAME unit-poll-filter COMMAND unit-poll-filter)

add_executable(unit-pipe-access pipe_access_test.cpp check.h "${CMAKE_SOURCE_DIR}/src/service/pipe_server.cpp")
target_link_libraries(unit-pipe-access PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-pipe-access)
add_test(NAME unit-pipe-access COMMAND unit-pipe-access)

# The other way round: the tray sends nothing to a pipe that isn't the service's.
add_executable(unit-pipe-client pipe_client_test.cpp check.h "${CMAKE_SOURCE_DIR}/src/tray/pipe_client.cpp"
  "${CMAKE_SOURCE_DIR}/src/service/pipe_server.cpp")
target_include_directories(unit-pipe-client PRIVATE "${CMAKE_SOURCE_DIR}/src/tray")
target_link_libraries(unit-pipe-client PRIVATE sovereign_service_lib advapi32)
sovereign_copy_asan_runtime(unit-pipe-client)
add_test(NAME unit-pipe-client COMMAND unit-pipe-client)

# The local network's lock with the VPN off, and the kill switch's filters, on
# the real filtering engine: with an administrator's rights (CI) all of it,
# without only the refusal. Alone:
# while it runs, the network of the machine it runs on is shut.
add_executable(unit-lan-guard-live lan_guard_live_test.cpp check.h "${CMAKE_SOURCE_DIR}/src/service/kill_switch_wfp.cpp")
target_link_libraries(unit-lan-guard-live PRIVATE sovereign_service_lib fwpuclnt ws2_32)
sovereign_copy_asan_runtime(unit-lan-guard-live)
add_test(NAME unit-lan-guard-live COMMAND unit-lan-guard-live)
set_tests_properties(unit-lan-guard-live PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)

# The control plane's threads racing each other (tests/tsan/stress_test.cpp):
# here its invariants under MSVC and ASan; the race detection itself is the
# tsan job's, on Linux.
add_executable(unit-control-concurrency "${CMAKE_SOURCE_DIR}/tests/tsan/stress_test.cpp" check.h)
target_include_directories(unit-control-concurrency PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(unit-control-concurrency PRIVATE sovereign_service_lib)
sovereign_copy_asan_runtime(unit-control-concurrency)
add_test(NAME unit-control-concurrency COMMAND unit-control-concurrency)

# The tray's logic raced by threads (tests/tsan/tray_stress_test.cpp): its
# results under MSVC and ASan here, data races in the tsan job.
add_executable(unit-tray-concurrency "${CMAKE_SOURCE_DIR}/tests/tsan/tray_stress_test.cpp" check.h)
target_include_directories(unit-tray-concurrency PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(unit-tray-concurrency PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-tray-concurrency)
add_test(NAME unit-tray-concurrency COMMAND unit-tray-concurrency)

add_executable(unit-tray-model tray_model_test.cpp check.h)
target_link_libraries(unit-tray-model PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-tray-model)
add_test(NAME unit-tray-model COMMAND unit-tray-model)

add_executable(unit-errand errand_test.cpp check.h)
target_link_libraries(unit-errand PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-errand)
add_test(NAME unit-errand COMMAND unit-errand)

add_executable(unit-fetch fetch_test.cpp check.h)
target_link_libraries(unit-fetch PRIVATE sovereign_tray_net)
sovereign_copy_asan_runtime(unit-fetch)
add_test(NAME unit-fetch COMMAND unit-fetch)

add_executable(unit-subscription subscription_test.cpp check.h)
target_link_libraries(unit-subscription PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-subscription)
add_test(NAME unit-subscription COMMAND unit-subscription)

add_executable(unit-relay relay_test.cpp check.h)
target_link_libraries(unit-relay PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-relay)
add_test(NAME unit-relay COMMAND unit-relay)

add_executable(unit-web-address web_address_test.cpp check.h)
target_link_libraries(unit-web-address PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-web-address)
add_test(NAME unit-web-address COMMAND unit-web-address)

add_executable(unit-app-rules app_rules_test.cpp check.h)
target_link_libraries(unit-app-rules PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-app-rules)
add_test(NAME unit-app-rules COMMAND unit-app-rules)

add_executable(unit-protocol-choice protocol_choice_test.cpp check.h)
target_link_libraries(unit-protocol-choice PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-protocol-choice)
add_test(NAME unit-protocol-choice COMMAND unit-protocol-choice)

add_executable(unit-cache-file cache_file_test.cpp check.h)
target_link_libraries(unit-cache-file PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-cache-file)
add_test(NAME unit-cache-file COMMAND unit-cache-file)

add_executable(unit-delays delays_test.cpp check.h)
target_link_libraries(unit-delays PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-delays)
add_test(NAME unit-delays COMMAND unit-delays)

add_executable(unit-way-trace way_trace_test.cpp check.h)
target_link_libraries(unit-way-trace PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-way-trace)
add_test(NAME unit-way-trace COMMAND unit-way-trace)

add_executable(unit-dns-times dns_times_test.cpp check.h)
target_link_libraries(unit-dns-times PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-dns-times)
add_test(NAME unit-dns-times COMMAND unit-dns-times)

add_executable(unit-dns-fallback dns_fallback_test.cpp check.h)
target_link_libraries(unit-dns-fallback PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-dns-fallback)
add_test(NAME unit-dns-fallback COMMAND unit-dns-fallback)

add_executable(unit-network-watch network_watch_test.cpp check.h)
target_link_libraries(unit-network-watch PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-network-watch)
add_test(NAME unit-network-watch COMMAND unit-network-watch)

add_executable(unit-way-history way_history_test.cpp check.h)
target_link_libraries(unit-way-history PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-way-history)
add_test(NAME unit-way-history COMMAND unit-way-history)

add_executable(unit-update update_test.cpp check.h signed_samples.h)
target_link_libraries(unit-update PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-update)
add_test(NAME unit-update COMMAND unit-update)

# The service's half of an update: what it refuses to run. Windows only.
add_executable(unit-self-update self_update_test.cpp check.h signed_samples.h "${CMAKE_SOURCE_DIR}/src/service/self_update_win.cpp")
target_link_libraries(unit-self-update PRIVATE sovereign_service_lib sovereign_tray_lib wtsapi32 userenv)
sovereign_copy_asan_runtime(unit-self-update)
add_test(NAME unit-self-update COMMAND unit-self-update)

add_executable(unit-updater updater_test.cpp check.h)
target_link_libraries(unit-updater PRIVATE sovereign_tray_net)
sovereign_copy_asan_runtime(unit-updater)
add_test(NAME unit-updater COMMAND unit-updater)

add_executable(unit-config-sync config_sync_test.cpp check.h)
target_link_libraries(unit-config-sync PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-config-sync)
add_test(NAME unit-config-sync COMMAND unit-config-sync)

add_executable(unit-exit-ip exit_ip_test.cpp check.h)
target_link_libraries(unit-exit-ip PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-exit-ip)
add_test(NAME unit-exit-ip COMMAND unit-exit-ip)

add_executable(unit-log-level log_level_test.cpp check.h)
target_link_libraries(unit-log-level PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-log-level)
add_test(NAME unit-log-level COMMAND unit-log-level)

add_executable(unit-share-links share_links_test.cpp check.h)
target_link_libraries(unit-share-links PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-share-links)
add_test(NAME unit-share-links COMMAND unit-share-links)

add_executable(unit-import-formats import_formats_test.cpp check.h)
target_link_libraries(unit-import-formats PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-import-formats)
add_test(NAME unit-import-formats COMMAND unit-import-formats)
# The configs the import builds, through the pinned sing-box's own `check`
# (SOVEREIGN_REFERENCE_SINGBOX, from tests/conformance; the build job has it).
if (SOVEREIGN_REFERENCE_SINGBOX)
  add_test(NAME import-configs-singbox-check
           COMMAND unit-import-formats --check "${SOVEREIGN_REFERENCE_SINGBOX}")
endif()

add_executable(unit-server-check server_check_test.cpp check.h)
target_link_libraries(unit-server-check PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-server-check)
add_test(NAME unit-server-check COMMAND unit-server-check)
# Its table of what sing-box refuses, asked of the pinned sing-box itself.
if (SOVEREIGN_REFERENCE_SINGBOX)
  add_test(NAME server-check-singbox-check
           COMMAND unit-server-check --check "${SOVEREIGN_REFERENCE_SINGBOX}")
endif()

add_executable(unit-combine combine_test.cpp check.h)
target_link_libraries(unit-combine PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-combine)
add_test(NAME unit-combine COMMAND unit-combine)
if (SOVEREIGN_REFERENCE_SINGBOX)
  add_test(NAME combine-configs-singbox-check COMMAND unit-combine --check "${SOVEREIGN_REFERENCE_SINGBOX}")
endif()

add_executable(unit-routing routing_test.cpp check.h)
target_link_libraries(unit-routing PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-routing)
add_test(NAME unit-routing COMMAND unit-routing)
if (SOVEREIGN_REFERENCE_SINGBOX)
  add_test(NAME routing-configs-singbox-check COMMAND unit-routing --check "${SOVEREIGN_REFERENCE_SINGBOX}")
endif()

add_executable(unit-diagnostics diagnostics_test.cpp check.h)
target_link_libraries(unit-diagnostics PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-diagnostics)
add_test(NAME unit-diagnostics COMMAND unit-diagnostics)

add_executable(unit-problem-report problem_report_test.cpp check.h)
target_link_libraries(unit-problem-report PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-problem-report)
add_test(NAME unit-problem-report COMMAND unit-problem-report)

add_executable(unit-support-report support_report_test.cpp check.h)
target_link_libraries(unit-support-report PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-support-report)
add_test(NAME unit-support-report COMMAND unit-support-report)

add_executable(unit-vitrine vitrine_test.cpp check.h)
target_link_libraries(unit-vitrine PRIVATE sovereign_tray_ui)
sovereign_copy_asan_runtime(unit-vitrine)
add_test(NAME unit-vitrine COMMAND unit-vitrine)

add_executable(unit-program-drop program_drop_test.cpp check.h)
target_link_libraries(unit-program-drop PRIVATE sovereign_tray_ui)
sovereign_copy_asan_runtime(unit-program-drop)
add_test(NAME unit-program-drop COMMAND unit-program-drop)

add_executable(unit-ui-style ui_style_test.cpp check.h)
target_link_libraries(unit-ui-style PRIVATE sovereign_tray_ui)
target_compile_definitions(unit-ui-style PRIVATE SOV_REPO_DIR="${CMAKE_SOURCE_DIR}")
sovereign_copy_asan_runtime(unit-ui-style)
add_test(NAME unit-ui-style COMMAND unit-ui-style)

add_executable(unit-autostart autostart_test.cpp check.h)
target_link_libraries(unit-autostart PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-autostart)
add_test(NAME unit-autostart COMMAND unit-autostart)

add_executable(unit-location location_test.cpp check.h)
target_link_libraries(unit-location PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-location)
add_test(NAME unit-location COMMAND unit-location)

add_executable(unit-lan lan_test.cpp check.h)
target_link_libraries(unit-lan PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-lan)
add_test(NAME unit-lan COMMAND unit-lan)

add_executable(unit-other-vpn other_vpn_test.cpp check.h)
target_link_libraries(unit-other-vpn PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-other-vpn)
add_test(NAME unit-other-vpn COMMAND unit-other-vpn)

add_executable(unit-warp warp_test.cpp check.h)
target_link_libraries(unit-warp PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-warp)
add_test(NAME unit-warp COMMAND unit-warp)

add_executable(unit-flags flags_test.cpp check.h)
target_link_libraries(unit-flags PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-flags)
add_test(NAME unit-flags COMMAND unit-flags)

add_executable(unit-profiles profiles_test.cpp check.h)
target_link_libraries(unit-profiles PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-profiles)
add_test(NAME unit-profiles COMMAND unit-profiles)

add_executable(unit-ssh-probe ssh_probe_test.cpp check.h)
target_link_libraries(unit-ssh-probe PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-ssh-probe)
add_test(NAME unit-ssh-probe COMMAND unit-ssh-probe)

add_executable(unit-own-flow own_flow_test.cpp check.h)
target_link_libraries(unit-own-flow PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-own-flow)
add_test(NAME unit-own-flow COMMAND unit-own-flow)

add_executable(unit-sni-scan sni_scan_test.cpp check.h)
target_link_libraries(unit-sni-scan PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-sni-scan)
add_test(NAME unit-sni-scan COMMAND unit-sni-scan)

# The client's ssh key in Windows' key storage and the agent ssh gets it through: signatures
# checked with the public half, and by OpenSSH's own ssh-add and ssh-keygen where they are.
add_executable(unit-ssh-agent ssh_agent_test.cpp check.h)
target_link_libraries(unit-ssh-agent PRIVATE sovereign_tray_net)
sovereign_copy_asan_runtime(unit-ssh-agent)
add_test(NAME unit-ssh-agent COMMAND unit-ssh-agent)

# The tray's files in a temporary %LOCALAPPDATA%: the move into profiles.
add_executable(unit-settings settings_test.cpp check.h)
target_link_libraries(unit-settings PRIVATE sovereign_tray_settings)
sovereign_copy_asan_runtime(unit-settings)
add_test(NAME unit-settings COMMAND unit-settings)

# The settings in one file under a password, and restoring them.
add_executable(unit-settings-file settings_file_test.cpp check.h)
target_link_libraries(unit-settings-file PRIVATE sovereign_tray_settings)
sovereign_copy_asan_runtime(unit-settings-file)
add_test(NAME unit-settings-file COMMAND unit-settings-file)

# ZXing's writer draws the codes the reader gets back.
add_executable(unit-qr-codes qr_codes_test.cpp check.h)
target_link_libraries(unit-qr-codes PRIVATE sovereign_tray_lib ZXing::ZXing)
sovereign_copy_asan_runtime(unit-qr-codes)
add_test(NAME unit-qr-codes COMMAND unit-qr-codes)

# The pictures QR codes are read from: a file always; the clipboard and the screen
# with a desktop (CI, or SOVEREIGN_DESKTOP_TESTS=1 - see the test).
add_executable(unit-capture capture_test.cpp check.h)
target_link_libraries(unit-capture PRIVATE sovereign_tray_capture ZXing::ZXing)
sovereign_copy_asan_runtime(unit-capture)
add_test(NAME unit-capture COMMAND unit-capture)

add_executable(unit-effective-config effective_config_test.cpp check.h)
target_link_libraries(unit-effective-config PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-effective-config)
add_test(NAME unit-effective-config COMMAND unit-effective-config)

add_executable(unit-log-lines log_lines_test.cpp check.h)
target_link_libraries(unit-log-lines PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-log-lines)
add_test(NAME unit-log-lines COMMAND unit-log-lines)

add_executable(unit-log-events log_events_test.cpp check.h)
target_link_libraries(unit-log-events PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-log-events)
add_test(NAME unit-log-events COMMAND unit-log-events)

add_executable(unit-config-text config_text_test.cpp check.h)
target_link_libraries(unit-config-text PRIVATE sovereign_tray_lib)
sovereign_copy_asan_runtime(unit-config-text)
add_test(NAME unit-config-text COMMAND unit-config-text)

# gocore-stub.dll: sovereign-gocore.dll's C ABI with no Go runtime behind it, so
# GoCore's C++ side runs under ASan too (why the real DLL can't: issue #9).
add_library(gocore-stub SHARED gocore_stub.cpp)

add_executable(unit-go-core go_core_test.cpp check.h)
target_link_libraries(unit-go-core PRIVATE sovereign_gocore_host)
add_dependencies(unit-go-core gocore-stub)
sovereign_copy_asan_runtime(unit-go-core)
add_test(NAME unit-go-core COMMAND unit-go-core)

# The checks from a console, against the internet as this machine sees it: by hand, not a ctest.
add_executable(diagnose-probe diagnose_probe.cpp)
target_link_libraries(diagnose-probe PRIVATE sovereign_tray_net)
sovereign_copy_asan_runtime(diagnose-probe)

# The subscription relay (tools/relay) through the tray's own fetch: by hand, not a ctest.
add_executable(relay-probe relay_probe.cpp)
target_link_libraries(relay-probe PRIVATE sovereign_tray_net)
sovereign_copy_asan_runtime(relay-probe)

# REALITY's site next to a server through the tray's own scan (Schannel), or one site (--one): by hand.
add_executable(sni-probe sni_probe.cpp)
target_link_libraries(sni-probe PRIVATE sovereign_tray_net sovereign_tray_lib)
sovereign_copy_asan_runtime(sni-probe)

# A WARP device registered at Cloudflare as the tray does it, and deleted right after: by hand.
add_executable(warp-probe warp_probe.cpp)
target_link_libraries(warp-probe PRIVATE sovereign_tray_net sovereign_tray_lib)
sovereign_copy_asan_runtime(warp-probe)
