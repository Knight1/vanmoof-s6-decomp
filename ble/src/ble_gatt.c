/*
 * ble_gatt.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The GATT notify pump for the VanMoof transport protocol (VMTP) over BLE: the
 * glue that drains the outbound VMTP ring buffer to the phone by issuing GATT
 * notifications on the VMTP characteristic. It bridges VanMoof's ring buffer
 * (vmtp_tx_peek / vmtp_tx_commit) to the Zephyr BLE host (bt_gatt_notify).
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. The BLE-host and ring helpers are vendor/sibling and kept
 * as externs. OEM address is in the function's banner.
 */

#include <stdint.h>
#include <stddef.h>

/* ---- BLE host (Zephyr, vendor) ------------------------------------------- */
extern void    *vmtp_conn_lookup(void *handle);           /* 0x2582c: conn record, +4 = bt_conn */
extern uint32_t bt_gatt_get_mtu(void *conn);              /* thunk 0x72f8c */
extern void    *gatt_notify_alloc(void *attr, int kind, void *ctx); /* 0x45e1c */
extern int      bt_gatt_notify_params(void *conn, void *params);    /* 0x462a4 */

/* ---- VMTP outbound ring (sibling) ---------------------------------------- */
extern int  vmtp_tx_peek(void *ring, void **out, int max);   /* 0x6e96a: peek up to max, returns len */
extern void vmtp_tx_commit(void *ring, int consumed);        /* 0x6e9aa: advance (or roll back with 0) */

/* ---- misc ---------------------------------------------------------------- */
extern void *ble_memset(void *d, int c, unsigned n);      /* 0x7b2ba */
extern void *g_vmtp_conn_handle;   /* 0x2000f808 */
extern void *g_gatt_notify_ctx;    /* 0x200030be */
extern void *g_gatt_attr;          /* 0x7cf60: VMTP characteristic attr */

struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_vmtp_gatt_log;   /* 0x200032a0 */
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);

/* =========================================================================
 * ble_gatt_notify_send  --  0x25920
 *
 * Look up the active VMTP connection, size one notification to the negotiated
 * ATT MTU (minus the 3-byte notify header), peek that many bytes from the TX
 * ring, and send them as a GATT notification. Commit the ring on success; roll
 * back and log on failure. Returns 0 on success, -0x80 if there is no connection,
 * -0x0b if the ring is empty, or the bt_gatt_notify error.
 * ========================================================================= */
int ble_gatt_notify_send(void *a, void *b, void *ring)
{
    uint8_t *conn_rec;
    void    *conn;
    void    *pdu;
    void    *data = NULL;
    int      mtu;
    int      len;
    int      rc;
    uint8_t  params[0x18];

    (void)a; (void)b;

    conn_rec = vmtp_conn_lookup(g_vmtp_conn_handle);
    if (conn_rec == NULL)
        return -0x80;
    conn = *(void **)(conn_rec + 4);
    mtu = (int)bt_gatt_get_mtu(conn);
    if (mtu == 0)
        return -0x80;

    len = vmtp_tx_peek(ring, &data, mtu - 3);
    if (len == 0)
        return -0x0b;

    pdu = gatt_notify_alloc(g_gatt_attr, 4, g_gatt_notify_ctx);
    ble_memset(params, 0, sizeof params);
    *(void **)(params + 4)      = pdu;
    *(void **)(params + 8)      = data;
    *(uint16_t *)(params + 0xc) = (uint16_t)len;

    rc = bt_gatt_notify_params(conn, params);
    if (rc == 0) {
        vmtp_tx_commit(ring, len);
    } else {
        vmtp_tx_commit(ring, 0);
        if ((g_vmtp_gatt_log->level & 7) != 0)
            vm_logf(g_vmtp_gatt_log, 1, "unable to send notify (err: %d)", rc);
    }
    return rc;
}
