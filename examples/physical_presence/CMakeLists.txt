cmake_minimum_required(VERSION 3.19)
project(SST-Physical-Presence-Example VERSION 1.0.0 LANGUAGES C)

enable_testing()

# Include main SST library, with the physical-context library (sst-physical)
set(SST_BUILD_PHYSICAL ON)
add_subdirectory(../../ ${CMAKE_BINARY_DIR}/sst-lib-build)

find_package(Threads REQUIRED)

add_executable(robot robot.c)
add_executable(locker locker.c)

target_link_libraries(robot sst-physical)
target_link_libraries(locker sst-physical)

# UWB ranging's radio (a DWM3001CDK's serial CLI) and the Wi-Fi RSSI reader
# (iw over the dongle link): POSIX only, so always built; each reports an
# error at run time if its hardware is not attached.
foreach(target robot locker)
  target_sources(${target} PRIVATE ../../physical/uwb_com/uwb_range_device.c
                                   ../../physical/wifi_com/wifi_rssi_device.c
                                   ../../physical/wifi_com/wifi_timing.c
                                   ../../physical/qr_com/qr_io.c
                                   ../../physical/temp_sensor_com/temp_sensor.c
                                   ../../physical/physical_com/cooperative_check.c)
  target_link_libraries(${target} Threads::Threads)
  # The QR stream scanner, run by absolute path from any working directory.
  target_compile_definitions(${target} PRIVATE
    QR_STREAM_SCAN="${CMAKE_CURRENT_SOURCE_DIR}/../../physical/qr_com/qr_stream_scan.py")
endforeach()

# Optional ggwave/ALSA-based ultrasound handshake transport (Linux only, and
# only when ALSA's dev package is installed and ggwave has been cloned into
# ../../physical/ultrasonic_com/ggwave, see ../../physical/README.md -- e.g. on
# the Raspberry Pi hardware, not on a development machine like macOS). ggwave
# itself is built from that source tree rather than found as a system library,
# since it is never installed system-wide.
find_library(ASOUND_LIB asound)
set(GGWAVE_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../physical/ultrasonic_com/ggwave)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND ASOUND_LIB AND EXISTS ${GGWAVE_SRC_DIR}/CMakeLists.txt)
  message(STATUS "ggwave/ALSA found: building --comm_type ultrasound support.")
  add_subdirectory(${GGWAVE_SRC_DIR} ${CMAKE_BINARY_DIR}/ggwave-build)
  foreach(target robot locker)
    # The handshake transport, plus the acoustic I/O for the PROXIMITY
    # keyed echo (whose protocol logic lives in sst-physical).
    target_sources(${target} PRIVATE ../../physical/ultrasonic_com/ggwave_sst_handshake.c
                                     ../../physical/ultrasonic_com/ultrasonic_echo_device.c)
    target_compile_definitions(${target} PRIVATE HAVE_GGWAVE_TRANSPORT)
    target_link_libraries(${target} ${ASOUND_LIB} ggwave)
  endforeach()
else()
  message(STATUS "ggwave/ALSA not found (or not on Linux): --comm_type ultrasound will report as unsupported.")
endif()

# Ambient-audio (Sound-Proof-inspired) SHARED_ACOUSTIC_ENVIRONMENT check. Its protocol logic
# lives in sst-physical; this adds the device layer, which captures with ALSA
# `arecord` and compares with the Python ambient_audio tool, both invoked at
# run time (no link-time dependency). Linux only.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(STATUS "Building AMBIENT_AUDIO support (needs arecord + python ambient_audio at run time).")
  foreach(target robot locker)
    target_sources(${target} PRIVATE ../../physical/ambient_audio_com/ambient_audio_device.c)
    target_compile_definitions(${target} PRIVATE HAVE_AMBIENT_AUDIO)
  endforeach()
else()
  message(STATUS "Not on Linux: AMBIENT_AUDIO will report as unsupported.")
endif()

# Optional pigpio-based IR handshake transport (Linux only, direct GPIO
# access, and requires root at runtime). pigpio is not an apt package on
# current Raspberry Pi OS; install it from source:
#   git clone https://github.com/joan2937/pigpio.git
#   cd pigpio && make && sudo make install
find_library(PIGPIO_LIB pigpio)
set(IR_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../physical/ir_com)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND PIGPIO_LIB AND EXISTS ${IR_SRC_DIR}/ir_sst_handshake.c)
  message(STATUS "pigpio found: building --comm_type ir support.")
  foreach(target robot locker)
    target_sources(${target} PRIVATE ../../physical/ir_com/ir_sst_handshake.c)
    target_compile_definitions(${target} PRIVATE HAVE_IR_TRANSPORT)
    target_link_libraries(${target} ${PIGPIO_LIB} rt)
  endforeach()
else()
  message(STATUS "pigpio not found (or not on Linux): --comm_type ir will report as unsupported.")
endif()

# Optional pigpio-based LiFi (LED + phototransistor) handshake transport and
# HK adapter. Same pigpio/root requirements as IR; see ../../physical/lifi_com/README.md.
set(LIFI_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../physical/lifi_com)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND PIGPIO_LIB AND EXISTS ${LIFI_SRC_DIR}/lifi_sst_handshake.c)
  message(STATUS "pigpio found: building --comm_type lifi support.")
  foreach(target robot locker)
    target_sources(${target} PRIVATE ../../physical/lifi_com/lifi_sst_handshake.c)
    target_compile_definitions(${target} PRIVATE HAVE_LIFI_TRANSPORT)
    target_link_libraries(${target} ${PIGPIO_LIB} rt)
  endforeach()
else()
  message(STATUS "pigpio not found (or not on Linux): --comm_type lifi will report as unsupported.")
endif()

# Optional BlueZ-based Bluetooth LE handshake transport and the BLE RSSI
# PROXIMITY check over it (Linux only, libbluetooth-dev installed, and
# requires root at runtime for advertising and raw HCI commands). The RSSI
# check's protocol logic lives in sst-physical; this adds the radio side.
find_library(BLUETOOTH_LIB bluetooth)
find_path(BLUETOOTH_INCLUDE bluetooth/l2cap.h)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND BLUETOOTH_LIB AND BLUETOOTH_INCLUDE)
  message(STATUS "BlueZ found: building --comm_type bluetooth support.")
  foreach(target robot locker)
    target_sources(${target} PRIVATE ../../physical/bluetooth_com/bt_link.c
                                     ../../physical/bluetooth_com/bt_sst_handshake.c
                                     ../../physical/bluetooth_com/ble_adv_rssi_device.c
                                     ../../physical/bluetooth_com/ble_timing.c)
    target_compile_definitions(${target} PRIVATE HAVE_BT_TRANSPORT)
    target_link_libraries(${target} ${BLUETOOTH_LIB})
  endforeach()
else()
  message(STATUS "BlueZ not found (or not on Linux): --comm_type bluetooth will report as unsupported.")
endif()
