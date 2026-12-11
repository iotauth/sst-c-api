# To debug, compile with:
# $ cmake -DCMAKE_BUILD_TYPE=Debug ../

cmake_minimum_required(VERSION 3.19)
project(sst-lib VERSION 1.0.0 LANGUAGES C)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_library(sst-c-api STATIC
  ${CMAKE_CURRENT_LIST_DIR}/src/auth_transport.c
  ${CMAKE_CURRENT_LIST_DIR}/src/c_api.c
  ${CMAKE_CURRENT_LIST_DIR}/src/c_common.c
  ${CMAKE_CURRENT_LIST_DIR}/src/c_crypto.c
  ${CMAKE_CURRENT_LIST_DIR}/src/c_secure_comm.c
  ${CMAKE_CURRENT_LIST_DIR}/src/load_config.c
  ${CMAKE_CURRENT_LIST_DIR}/src/ipfs.c
  ${CMAKE_CURRENT_LIST_DIR}/physical_com/plan_json.c
  ${CMAKE_CURRENT_LIST_DIR}/physical_com/session_ctl.c
  ${CMAKE_CURRENT_LIST_DIR}/physical_com/freshness.c
  ${CMAKE_CURRENT_LIST_DIR}/physical_com/hk.c
  ${CMAKE_CURRENT_LIST_DIR}/ultrasonic_com/ultrasonic_echo.c
  ${CMAKE_CURRENT_LIST_DIR}/ultrasonic_com/ultrasonic_echo_plan.c
  ${CMAKE_CURRENT_LIST_DIR}/ambient_audio_com/ambient_audio.c
  ${CMAKE_CURRENT_LIST_DIR}/ambient_audio_com/ambient_audio_plan.c
  ${CMAKE_CURRENT_LIST_DIR}/physical_com/rssi_check.c
  ${CMAKE_CURRENT_LIST_DIR}/uwb_com/uwb_range.c
  ${CMAKE_CURRENT_LIST_DIR}/uwb_com/uwb_locate.c
  ${CMAKE_CURRENT_LIST_DIR}/bluetooth_com/ble_adv_rssi.c)

set_target_properties(sst-c-api PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Statically link OpenSSL into sst-c-api. libm (m) is needed by the plan
# tokenizer and the UWB trilateration; PUBLIC so dependents link it too.
target_link_libraries(sst-c-api PUBLIC OpenSSL::Crypto OpenSSL::SSL Threads::Threads m)

target_include_directories(sst-c-api PUBLIC
  $<INSTALL_INTERFACE:include>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
)

# Compiler flags
if(MSVC)
  target_compile_options(sst-c-api PRIVATE /W4 /WX)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
# Exclude errors, because some can use GNU-specific variadic arguments. This is done for only compiling the SST library.
else()
  target_compile_options(sst-c-api PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

# Set DEBUG flag for Debug builds
if(CMAKE_BUILD_TYPE STREQUAL "Debug" OR CMAKE_BUILD_TYPE STREQUAL "DEBUG")
  message(STATUS "Enabling DEBUG flag")
  target_compile_definitions(sst-c-api PRIVATE DEBUG=1)
endif()

# Install the library
# Installs in /usr/local/lib/cmake/sst-lib/sst-libTargets.cmake & sst-libTargets-noconfig.cmake
# Contains target definitions for sst-c-api
# Helps CMake know how to link against sst-c-api

# sst-libTargets-noconfig.cmake Acts as the entry point for find_package(sst-lib)
# Defines where to look for sst-libTargets.cmake
install(TARGETS sst-c-api
  EXPORT sst-libTargets
  LIBRARY DESTINATION lib
  ARCHIVE DESTINATION lib
  RUNTIME DESTINATION bin
)

# Export targets for find_package()
include(CMakePackageConfigHelpers)

install(
  EXPORT sst-libTargets
  FILE sst-libTargets.cmake
  NAMESPACE sst-lib::
  DESTINATION lib/cmake/sst-lib
)

# Creates in /usr/local/lib/cmake/sst-lib/sst-libConfig.cmake
# Acts as the entry point for find_package(sst-lib)
# Defines where to look for sst-libTargets.cmake
configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/sst-libConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/sst-libConfig.cmake
  INSTALL_DESTINATION lib/cmake/sst-lib
)
install(
  FILES ${CMAKE_CURRENT_BINARY_DIR}/sst-libConfig.cmake
  DESTINATION lib/cmake/sst-lib
)

# Install headers
install(FILES src/c_api.h DESTINATION include/sst-c-api)

# Build unit tests
enable_testing()

add_executable(crypto_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/c_crypto_test.c)
target_link_libraries(crypto_test PRIVATE sst-c-api)
add_test(NAME crypto_test COMMAND crypto_test)

add_executable(hk_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/hk_test.c)
target_link_libraries(hk_test PRIVATE sst-c-api)
target_compile_options(hk_test PRIVATE -UNDEBUG)
add_test(NAME hk_test COMMAND hk_test)

add_executable(freshness_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/freshness_test.c)
target_link_libraries(freshness_test PRIVATE sst-c-api)
target_compile_options(freshness_test PRIVATE -UNDEBUG)
add_test(NAME freshness_test COMMAND freshness_test)

add_executable(ultrasonic_echo_test ${CMAKE_CURRENT_SOURCE_DIR}/ultrasonic_com/ultrasonic_echo_test.c)
target_link_libraries(ultrasonic_echo_test PRIVATE sst-c-api)
target_compile_options(ultrasonic_echo_test PRIVATE -UNDEBUG)
add_test(NAME ultrasonic_echo_test COMMAND ultrasonic_echo_test)

add_executable(rssi_check_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/rssi_check_test.c)
target_link_libraries(rssi_check_test PRIVATE sst-c-api)
target_compile_options(rssi_check_test PRIVATE -UNDEBUG)
add_test(NAME rssi_check_test COMMAND rssi_check_test)

add_executable(wifi_rssi_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/wifi_rssi_test.c
  ${CMAKE_CURRENT_SOURCE_DIR}/wifi_com/wifi_rssi.c)
target_compile_options(wifi_rssi_test PRIVATE -UNDEBUG)
add_test(NAME wifi_rssi_test COMMAND wifi_rssi_test)

add_executable(ble_adv_rssi_test ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/ble_adv_rssi_test.c)
target_link_libraries(ble_adv_rssi_test PRIVATE sst-c-api)
target_compile_options(ble_adv_rssi_test PRIVATE -UNDEBUG)
add_test(NAME ble_adv_rssi_test COMMAND ble_adv_rssi_test)

add_executable(benchmark_test ${CMAKE_CURRENT_SOURCE_DIR}/examples/physical_presence/benchmark_test.c)
target_link_libraries(benchmark_test PRIVATE sst-c-api)
target_compile_options(benchmark_test PRIVATE -UNDEBUG)
add_test(NAME benchmark_test COMMAND benchmark_test)

# Standalone BLE connection-based timing test (Linux + BlueZ only; needs root
# at run time). Uses the real LE L2CAP link (bt_link.c) and ble_timing.c, with
# a fixed shared key, to measure the connection challenge--response RTT.
find_library(BLUETOOTH_LIB_TIMING bluetooth)
find_path(BLUETOOTH_INCLUDE_TIMING bluetooth/l2cap.h)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND BLUETOOTH_LIB_TIMING AND BLUETOOTH_INCLUDE_TIMING)
  add_executable(ble_timing_test
    ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/ble_timing_test.c
    ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/ble_timing.c
    ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/bt_link.c)
  target_link_libraries(ble_timing_test PRIVATE sst-c-api ${BLUETOOTH_LIB_TIMING})
  target_compile_options(ble_timing_test PRIVATE -UNDEBUG)

  # BLE<->TCP byte-pump relay for the BLE timing relay experiment (keyless).
  add_executable(ble_relay_pump
    ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/ble_relay_pump.c
    ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/bt_link.c)
  target_link_libraries(ble_relay_pump PRIVATE ${BLUETOOTH_LIB_TIMING})
endif()

add_executable(uwb_range_test ${CMAKE_CURRENT_SOURCE_DIR}/uwb_com/uwb_range_test.c)
target_link_libraries(uwb_range_test PRIVATE sst-c-api)
target_compile_options(uwb_range_test PRIVATE -UNDEBUG)
add_test(NAME uwb_range_test COMMAND uwb_range_test)

add_executable(uwb_locate_test ${CMAKE_CURRENT_SOURCE_DIR}/uwb_com/uwb_locate_test.c)
target_link_libraries(uwb_locate_test PRIVATE sst-c-api)
target_compile_options(uwb_locate_test PRIVATE -UNDEBUG)
add_test(NAME uwb_locate_test COMMAND uwb_locate_test)
add_executable(resource_cleanup_test tests/resource_cleanup_test.c)
target_link_libraries(resource_cleanup_test PRIVATE sst-c-api)
add_test(NAME resource_cleanup_test COMMAND resource_cleanup_test ${CMAKE_CURRENT_BINARY_DIR})
set_tests_properties(resource_cleanup_test PROPERTIES TIMEOUT 15)

add_executable(auth_request_test tests/auth_request_test.c)
target_link_libraries(auth_request_test PRIVATE sst-c-api)
add_test(NAME auth_request_test COMMAND auth_request_test)
set_tests_properties(auth_request_test PROPERTIES TIMEOUT 15)

add_executable(auth_transport_test tests/auth_transport_test.c)
target_link_libraries(auth_transport_test PRIVATE sst-c-api)
add_test(NAME auth_transport_test COMMAND auth_transport_test)
set_tests_properties(auth_transport_test PROPERTIES TIMEOUT 45)

add_executable(udp_server_cleanup_test tests/udp_server_cleanup_test.c)
target_link_libraries(udp_server_cleanup_test PRIVATE sst-c-api)
add_test(NAME udp_server_cleanup_test COMMAND udp_server_cleanup_test)
set_tests_properties(udp_server_cleanup_test PROPERTIES TIMEOUT 15)
