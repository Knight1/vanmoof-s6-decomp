/*
 * od_dtc.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The diagnostic-trouble-code (DTC) Object-Dictionary command surface: the
 * get/set handlers the APP topic node (ble/src/ssp2_node.c) dispatches to for the
 * bike/dtc topics. The DTC code->name decode and the per-ECU fault map are in
 * docs/dtc-codes.md; this is the phone-facing read/clear API over the active-DTC
 * container. Topics (1.8.8):
 *
 *   0x102 bike/dtc        set  -> inject a DTC, or forward an OD object over CAN
 *   0x103 bike/dtc_list   get  -> publish [count][up to 127 u16 codes][overflow]
 *                         set  -> look up one DTC by code and publish its detail
 *   0x104 bike/dtc_clear  set  -> clear all DTCs, then echo the (empty) list
 *
 * The active DTCs live in a container object (g_dtc_container @0x200021ac) with a
 * small vtable: a method that primes an iterator, and a lookup-by-code method.
 * The container, the DTC engine (set/clear) and the CAN path are left extern.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. The container's internal iterator (a 0x28-byte state its
 * vtable[0] fills, advanced by an embedded next() pointer) is modelled through
 * the dtc_iter_* externs rather than by reproducing its private field offsets.
 * Self-contained: <stdint.h>/<stddef.h> + the externs below.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH    1
#define DTC_LIST_MAX     0x7f    /* cap on codes carried in one dtc_list response */
#define DTC_LIST_BYTES  0x102    /* [count:2][127 x u16:254][overflow trailer:2] */

/* ---- the active-DTC container (RAM, with a vtable) ------------------------ */
extern uint8_t g_dtc_container[];   /* 0x200021ac */

/* Container operations (its vtable methods / internal iterator), left extern:
 *   dtc_iter_begin   - vtable[0]: prime a 0x28-byte iterator over the container
 *   dtc_iter_at_end  - the iterator's index >= count test
 *   dtc_iter_next    - advance the iterator, return the current DTC code
 *   dtc_container_lookup - vtable[0x10]: find a DTC by 32-bit code, fill a
 *                          12-byte record, return non-zero when found */
extern void     dtc_iter_begin(void *container, void *iter);
extern int      dtc_iter_at_end(const void *iter);
extern uint16_t dtc_iter_next(void *iter);
extern int      dtc_container_lookup(void *container, uint32_t code, void *record);

/* ---- DTC engine + transport (other modules) ------------------------------- */
extern void dtc_set(const void *msg);      /* named: inject the DTC in the message */
extern void dtc_clear_all(void);           /* 0x2cf34: clear every active DTC */
extern int  ps_canbus_od_send(unsigned obj); /* named: send an OD object over CAN */

/* ---- SSP2 message path + mem helpers -------------------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */
extern void    *ble_memset(void *d, int c, unsigned n);      /* 0x7b2ba */
extern void    *ble_memcpy(void *d, const void *s, unsigned n); /* 0x7b26a */

/* forward decl (dtc_clear echoes via the list getter) */
void od_get_dtc_list(const uint8_t *req);

/* =========================================================================
 * dtc_publish_one  --  0x6ccce
 *
 * Publish one DTC's detail on topic 0x102 (bike/dtc): code + the 12-byte record
 * the container returned (a status byte, a u16, and a u32), zero-padded.
 * ========================================================================= */
void dtc_publish_one(uint16_t code, const uint8_t *record)
{
    uint8_t *msg = ssp2_msg_alloc(0xd, 0x102, SSP2_PUBLISH, 0);

    if (msg != NULL) {
        *(uint16_t *)(msg + 5)  = code;
        msg[7]                  = record[6];
        *(uint16_t *)(msg + 8)  = *(const uint16_t *)(record + 4);
        *(uint32_t *)(msg + 10) = *(const uint32_t *)(record + 0);
        *(uint32_t *)(msg + 14) = 0;
    }
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_dtc  --  0x6cd5c   (bike/dtc, od 0x102 SET)
 *
 * Payload byte[2] selects the action: 1 injects the DTC carried in the message;
 * otherwise the 16-bit object id in payload[0..1] is forwarded over CAN.
 * ========================================================================= */
void od_set_dtc(const uint8_t *req)
{
    if (req[7] == 1)
        dtc_set(req);
    else
        ps_canbus_od_send(*(const uint16_t *)(req + 5));
}

/* =========================================================================
 * od_get_dtc_list  --  0x2cdb0   (bike/dtc_list, od 0x103 GET)
 *
 * Enumerate the active-DTC container into a count-prefixed array of 16-bit codes
 * (up to 127) and publish the fixed 0x102-byte blob. More than 127 active DTCs
 * sets the count to 0x80 and writes an 0xff00 overflow trailer.
 * ========================================================================= */
void od_get_dtc_list(const uint8_t *req)
{
    uint8_t   resp[DTC_LIST_BYTES];
    uint8_t   iter[0x28];
    uint16_t *slot;
    int16_t   count;
    uint8_t  *msg;

    (void)req;
    ble_memset(resp, 0, sizeof resp);
    ble_memset(iter, 0, sizeof iter);
    dtc_iter_begin(g_dtc_container, iter);

    count = 0;
    slot  = (uint16_t *)resp;        /* resp[0..1] is the count slot */
    while (!dtc_iter_at_end(iter)) {
        count++;
        slot++;                      /* step past the count into the code array */
        *slot = dtc_iter_next(iter);
        if (count == DTC_LIST_MAX) { /* array full: mark overflow */
            *(uint16_t *)(resp + 0x100) = 0xff00;
            count = 0x80;
            break;
        }
    }

    msg = ssp2_msg_alloc(DTC_LIST_BYTES, 0x103, SSP2_PUBLISH, 0);
    if (msg != NULL) {
        *(uint16_t *)resp = (uint16_t)count;
        ble_memcpy(msg + 5, resp, DTC_LIST_BYTES);
    }
    app_node_submit(msg);
}

/* =========================================================================
 * od_query_dtc  --  0x2cd80   (bike/dtc_list, od 0x103 SET)
 *
 * Look up a single DTC by the 32-bit code in the payload; if present, publish
 * its detail. (A SET on dtc_list is used as a per-code query.)
 * ========================================================================= */
void od_query_dtc(const uint8_t *req)
{
    uint8_t record[12];

    if (dtc_container_lookup(g_dtc_container, *(const uint32_t *)(req + 5), record))
        dtc_publish_one(*(const uint16_t *)(req + 5), record);
}

/* =========================================================================
 * od_clear_dtc  --  0x6cd70   (bike/dtc_clear, od 0x104 SET)
 *
 * Clear every active DTC, then re-publish the (now empty) list.
 * ========================================================================= */
void od_clear_dtc(const uint8_t *req)
{
    (void)req;
    dtc_clear_all();
    od_get_dtc_list(NULL);
}
