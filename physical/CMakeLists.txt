# Physical-context checks (verification-plan reader, action gate, and the
# PROXIMITY / POSITION / ambient-audio protocol logic). Built only with
# -DSST_BUILD_PHYSICAL=ON; the core sst-c-api library does not depend on it.
# Device and transport adapters (GPIO, ALSA, BlueZ, serial, iw) are not part
# of this library; examples/physical_presence compiles the ones it needs.

add_library(sst-physical STATIC
  ${CMAKE_CURRENT_SOURCE_DIR}/physical_com/plan_json.c
  ${CMAKE_CURRENT_SOURCE_DIR}/physical_com/session_ctl.c
  ${CMAKE_CURRENT_SOURCE_DIR}/physical_com/freshness.c
  ${CMAKE_CURRENT_SOURCE_DIR}/physical_com/hk.c
  ${CMAKE_CURRENT_SOURCE_DIR}/physical_com/rssi_check.c
  ${CMAKE_CURRENT_SOURCE_DIR}/ultrasonic_com/ultrasonic_echo.c
  ${CMAKE_CURRENT_SOURCE_DIR}/ultrasonic_com/ultrasonic_echo_plan.c
  ${CMAKE_CURRENT_SOURCE_DIR}/ambient_audio_com/ambient_audio.c
  ${CMAKE_CURRENT_SOURCE_DIR}/ambient_audio_com/ambient_audio_plan.c
  ${CMAKE_CURRENT_SOURCE_DIR}/uwb_com/uwb_range.c
  ${CMAKE_CURRENT_SOURCE_DIR}/uwb_com/uwb_locate.c
  ${CMAKE_CURRENT_SOURCE_DIR}/bluetooth_com/ble_adv_rssi.c)

set_target_properties(sst-physical PROPERTIES POSITION_INDEPENDENT_CODE ON)

# libm is needed by the plan tokenizer and the UWB trilateration.
target_link_libraries(sst-physical PUBLIC sst-c-api m)

if(MSVC)
  target_compile_options(sst-physical PRIVATE /W4 /WX)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
# Same as sst-c-api: no -Werror on macOS.
else()
  target_compile_options(sst-physical PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Debug" OR CMAKE_BUILD_TYPE STREQUAL "DEBUG")
  target_compile_definitions(sst-physical PRIVATE DEBUG=1)
endif()

# Unit tests. They assert(), so keep assertions on in Release builds.
function(sst_physical_test name source)
  add_executable(${name} ${source} ${ARGN})
  target_link_libraries(${name} PRIVATE sst-physical)
  target_compile_options(${name} PRIVATE -UNDEBUG)
  add_test(NAME ${name} COMMAND ${name})
endfunction()

sst_physical_test(hk_test tests/hk_test.c)
sst_physical_test(freshness_test tests/freshness_test.c)
sst_physical_test(rssi_check_test tests/rssi_check_test.c)
sst_physical_test(wifi_rssi_test tests/wifi_rssi_test.c wifi_com/wifi_rssi.c)
sst_physical_test(ultrasonic_echo_test ultrasonic_com/ultrasonic_echo_test.c)
sst_physical_test(ble_adv_rssi_test bluetooth_com/ble_adv_rssi_test.c)
sst_physical_test(uwb_range_test uwb_com/uwb_range_test.c)
sst_physical_test(uwb_locate_test uwb_com/uwb_locate_test.c)
