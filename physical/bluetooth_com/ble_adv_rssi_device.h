#ifndef SST_PHYSICAL_BLE_ADV_RSSI_DEVICE_H
#define SST_PHYSICAL_BLE_ADV_RSSI_DEVICE_H

#include "ble_adv_rssi.h"

/* ble_adv_radio on this host's Bluetooth controller through raw HCI
 * (BlueZ; needs CAP_NET_RAW): non-connectable advertising of the tag as
 * manufacturer-specific data, and passive scanning that reports each
 * received advertising packet carrying it with that packet's RSSI. Works
 * alongside an LE connection on the same controller (Raspberry Pi 4). */
typedef struct ble_adv_rssi_device ble_adv_rssi_device;

ble_adv_rssi_device* ble_adv_rssi_device_open(void);
void ble_adv_rssi_device_bind(ble_adv_rssi_device* radio, ble_adv_radio* out);
/* Stops any advertising or scanning it started. */
void ble_adv_rssi_device_close(ble_adv_rssi_device* radio);

#endif  // SST_PHYSICAL_BLE_ADV_RSSI_DEVICE_H
