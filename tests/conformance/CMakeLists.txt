# ClientHello parsing and canonicalization against captures of the pinned
# reference sing-box (fixtures/*.hex, recorded by conformance-harness --save).
add_executable(conformance-client-hello client_hello_test.cpp "${CMAKE_SOURCE_DIR}/tests/unit/check.h")
target_include_directories(conformance-client-hello PRIVATE "${CMAKE_SOURCE_DIR}/tests/unit")
target_link_libraries(conformance-client-hello PRIVATE sovereign_conformance)
sovereign_copy_asan_runtime(conformance-client-hello)
add_test(NAME conformance-client-hello
         COMMAND conformance-client-hello "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

# Reading a QUIC first flight: RFC 9001 and BLAKE2 vectors, salamander, the
# golden Hysteria 2 flights, the transport parameter masks.
add_executable(conformance-quic-initial quic_initial_test.cpp "${CMAKE_SOURCE_DIR}/tests/unit/check.h")
target_include_directories(conformance-quic-initial PRIVATE "${CMAKE_SOURCE_DIR}/tests/unit")
target_link_libraries(conformance-quic-initial PRIVATE sovereign_conformance)
sovereign_copy_asan_runtime(conformance-quic-initial)
add_test(NAME conformance-quic-initial
         COMMAND conformance-quic-initial "${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
                                          "${CMAKE_CURRENT_SOURCE_DIR}/golden")

# WireGuard's first packet: BLAKE2s vectors, mac1, the golden WARP handshake.
add_executable(conformance-wireguard-initiation wireguard_initiation_test.cpp "${CMAKE_SOURCE_DIR}/tests/unit/check.h")
target_include_directories(conformance-wireguard-initiation PRIVATE "${CMAKE_SOURCE_DIR}/tests/unit")
target_link_libraries(conformance-wireguard-initiation PRIVATE sovereign_conformance)
sovereign_copy_asan_runtime(conformance-wireguard-initiation)
add_test(NAME conformance-wireguard-initiation COMMAND conformance-wireguard-initiation)

# The harness (harness.cpp): what a client puts on the wire for each case,
# compared with golden/<case>.hex - one ClientHello of the pinned reference
# (WARP's: one WireGuard handshake).
# Our side is the real sovereign-gocore.dll, hosted in-process; the reference
# side runs only when the release binary is configured (CI downloads it,
# sha256-pinned). Neither runs under ASan: issue #9.
add_executable(conformance-harness harness.cpp)
target_link_libraries(conformance-harness PRIVATE sovereign_conformance sovereign_gocore_host sovereign_service_lib
                      sovereign_tray_lib sovereign_common ws2_32)
add_dependencies(conformance-harness sovereign_gocore_dll)

set(SOVEREIGN_REFERENCE_SINGBOX "" CACHE FILEPATH
    "The pinned official sing-box release binary, the conformance reference; empty skips its tests")
set(conformanceCases anytls-reality-chrome anytls-tls-chrome vless-reality-firefox vless-tls-chrome-http11
    hysteria2 hysteria2-salamander hysteria2-hop tuic warp)
if (NOT SOVEREIGN_ENABLE_ASAN)
  foreach(case IN LISTS conformanceCases)
    add_test(NAME conformance-gocore-${case}
             COMMAND conformance-harness ${case}
                     --gocore "${CMAKE_BINARY_DIR}/src/service/sovereign-gocore.dll"
                     --golden "${CMAKE_CURRENT_SOURCE_DIR}/golden/${case}.hex")
    if (SOVEREIGN_REFERENCE_SINGBOX)
      add_test(NAME conformance-reference-${case}
               COMMAND conformance-harness ${case}
                       --binary "${SOVEREIGN_REFERENCE_SINGBOX}"
                       --golden "${CMAKE_CURRENT_SOURCE_DIR}/golden/${case}.hex")
    endif()
  endforeach()
  # The harness isn't vacuous. Since sing-box 1.14.5 a REALITY chrome hello
  # matches plain TLS chrome (X25519MLKEM768 is no longer stripped), so that
  # pair cannot be the negative check. Firefox against the chrome TLS golden
  # must still fail.
  add_test(NAME conformance-gocore-detects-a-difference
           COMMAND conformance-harness vless-reality-firefox
                   --gocore "${CMAKE_BINARY_DIR}/src/service/sovereign-gocore.dll"
                   --golden "${CMAKE_CURRENT_SOURCE_DIR}/golden/anytls-tls-chrome.hex")
  # Its specific verdict, not just any failure (a crash would pass WILL_FAIL).
  set_tests_properties(conformance-gocore-detects-a-difference PROPERTIES
                       PASS_REGULAR_EXPRESSION "supported_groups.*FAIL: 5 of 5 ClientHellos differ from the golden one")
  # A link's alpn reaches the wire and takes chrome's ALPS (h2) with it: against
  # chrome's default hello only http/1.1 is offered and ALPS is gone.
  add_test(NAME conformance-gocore-alpn-drops-alps
           COMMAND conformance-harness vless-tls-chrome-http11
                   --gocore "${CMAKE_BINARY_DIR}/src/service/sovereign-gocore.dll"
                   --golden "${CMAKE_CURRENT_SOURCE_DIR}/golden/anytls-tls-chrome.hex")
  set_tests_properties(conformance-gocore-alpn-drops-alps PROPERTIES
                       PASS_REGULAR_EXPRESSION
                       "ours 0908687474702f31.*application_settings: missing in ours.*FAIL: 5 of 5 ClientHellos differ")
  # WARP's handshake against one without the device's bytes (the golden one,
  # them zeroed), and one that passes the VPN by.
  add_test(NAME conformance-gocore-warp-knows-the-device
           COMMAND conformance-harness warp
                   --gocore "${CMAKE_BINARY_DIR}/src/service/sovereign-gocore.dll"
                   --golden "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/warp-no-device.hex")
  set_tests_properties(conformance-gocore-warp-knows-the-device PROPERTIES
                       PASS_REGULAR_EXPRESSION
                       "reference reserved 000000.*ours      reserved 21ee10.*FAIL: 5 of 5 handshakes differ")
  add_test(NAME conformance-gocore-warp-past-the-vpn
           COMMAND conformance-harness warp-past-the-vpn
                   --gocore "${CMAKE_BINARY_DIR}/src/service/sovereign-gocore.dll"
                   --golden "${CMAKE_CURRENT_SOURCE_DIR}/golden/warp.hex")
  set_tests_properties(conformance-gocore-warp-past-the-vpn PROPERTIES
                       PASS_REGULAR_EXPRESSION "run 1: WARP's packet went to Cloudflare past the VPN")
endif()
