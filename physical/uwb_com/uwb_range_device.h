#ifndef SST_PHYSICAL_UWB_RANGE_DEVICE_H
#define SST_PHYSICAL_UWB_RANGE_DEVICE_H

#include "uwb_range.h"

/* A Qorvo DWM3001CDK running the DW3_QM33_SDK CLI firmware (FiRa INITF/
 * RESPF), driven over its nRF52 USB serial port (J20), as the radio for
 * uwb_range_run(). Both sides use initiator address 0 and responder
 * address 1; the session ID and vupper64 come from uwb_range_session. */
typedef struct uwb_range_device uwb_range_device;

/* device: a serial port path, or NULL for the single
 * /dev/serial/by-id/usb-Nordic_Semiconductor_nRF52_USB_Product_* port.
 * Stops any ranging left running. @return NULL on failure. */
uwb_range_device* uwb_range_device_open(const char* device);
void uwb_range_device_close(uwb_range_device* cli);
void uwb_range_device_bind(uwb_range_device* cli, uwb_range_radio* radio);

#endif  // SST_PHYSICAL_UWB_RANGE_DEVICE_H
