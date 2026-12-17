#ifndef SST_PHYSICAL_ULTRASONIC_ECHO_DEVICE_H
#define SST_PHYSICAL_ULTRASONIC_ECHO_DEVICE_H

#include "ultrasonic_echo.h"

/* ALSA/ggwave implementation of ultrasonic_echo_audio (Linux only). Uses
 * the same 48 kHz mono 16-bit PCM and ggwave ULTRASOUND_FAST protocol
 * shifted to start at ~10.5 kHz as ggwave_sst_handshake.c -- audible-range
 * despite the protocol's name. */
typedef struct ultrasonic_echo_device ultrasonic_echo_device;

/* Opens both devices and sets them up; done outside any timed window.
 * @return NULL (after logging why) if either device can't be opened. */
ultrasonic_echo_device* ultrasonic_echo_device_open(const char* mic_device,
                                                    const char* spk_device);
void ultrasonic_echo_device_close(ultrasonic_echo_device* audio);
void ultrasonic_echo_device_bind(ultrasonic_echo_device* audio,
                                 ultrasonic_echo_audio* io);

#endif  // SST_PHYSICAL_ULTRASONIC_ECHO_DEVICE_H
