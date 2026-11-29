/*
 * device_serial.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The device-serial dictionary: the shared OD handler the vm CAN OD transport
 * (ble/src/vmtp_can_od.c) dispatches to for the "serial report" object (node
 * 0x87) of every device class, registered in the OD object registry (0x959ec)
 * under 0xA4/0x87 (battery), 0xA7/0x87 (charger) and 0x00/0x87 (internal). The
 * ble caches the 0x0d-byte serial of each of the nine sub-devices here so it can
 * report the whole fleet's serials to the phone / cloud.
 *
 * A handler is invoked as fn(ctx, reg, od_header, msg); od_header[0] is the
 * reporting device id and msg->zero carries the report status.
 *
 *   msg->zero == 0 (ok):   find the device by id; if its serial changed, store
 *                          the new 0x0d bytes, raise the persist-dirty flag and
 *                          submit the device's work item. Return 0.
 *   msg->zero != 0 (err):  log "Unable to get serial for device %d (err=%d)".
 *   id not found / error:  return -EINVAL.
 *
 * The device metadata table (id at +0 of each 0x0c-byte entry) is in flash; the
 * serial cache, dirty flag and per-device work items are in RAM.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in the function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_EINVAL   (-22)   /* 0xffffffea */

/* ---- the CAN OD handler invocation descriptor (from vmtp_can_od.c) --------- */
struct can_od_msg {
    const void *data;
    int         len;
    uint32_t    zero;    /* report status: 0 = ok, else an error code */
    uint32_t    arg;
};

/* ---- the nine-device serial dictionary ------------------------------------ */
extern uint8_t g_device_meta[];        /* 0x7d508 (flash): 9 x 0x0c, id at +0 */
extern uint8_t g_device_serial[];      /* 0x20013257 (RAM): 9 x 0x0d serials */
extern uint8_t g_device_serial_dirty;  /* 0x20013255 (RAM): persist-dirty flag */
extern uint8_t g_device_work[];        /* 0x2000a248 (RAM): 9 x 0x58 work items */

extern int   ble_memcmp(const void *a, const void *b, unsigned n);  /* 0x7b24a */
extern void *ble_memcpy(void *d, const void *s, unsigned n);        /* 0x7b26a */
extern void  work_submit(void *work);                              /* 0x636b4 */

/* ---- logging -------------------------------------------------------------- */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_serial_log;   /* 0x20003308 */
static const char S_SERIAL_ERR[] = "Unable to get serial for device %d (err=%d)";
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);

/* =========================================================================
 * device_serial_store  --  0x2bb00   (CAN 0x??/0x87 serial report, shared)
 * ========================================================================= */
int device_serial_store(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    (void)ctx; (void)reg;

    if (msg->zero == 0) {
        for (int i = 0; i < 9; i++) {
            uint8_t *serial;

            if (g_device_meta[i * 0x0c] != od[0])
                continue;

            serial = &g_device_serial[i * 0x0d];
            if (ble_memcmp(serial, msg->data, 0x0d) != 0) {
                ble_memcpy(serial, msg->data, 0x0d);
                g_device_serial_dirty = 1;
            }
            work_submit(&g_device_work[i * 0x58]);
            return 0;
        }
    } else if ((g_serial_log->level & 7) != 0) {
        vm_logf(g_serial_log, 1, S_SERIAL_ERR, od[0], msg->zero);
    }

    return SSP2_EINVAL;
}
