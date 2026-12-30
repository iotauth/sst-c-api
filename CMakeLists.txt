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
  ${CMAKE_CURRENT_LIST_DIR}/src/ipfs.c)

set_target_properties(sst-c-api PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Statically link OpenSSL into sst-c-api
target_link_libraries(sst-c-api PUBLIC OpenSSL::Crypto OpenSSL::SSL Threads::Threads)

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

# Physical-context checks (physical/): off by default, so the core library and
# its users build without them. examples/physical_presence turns this on.
option(SST_BUILD_PHYSICAL "Build the physical-context library and its tests" OFF)
if(SST_BUILD_PHYSICAL)
  add_subdirectory(physical)
endif()
