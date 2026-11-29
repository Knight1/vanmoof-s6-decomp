/*
 * od_ftp.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The file-transfer (FTP) Object-Dictionary command surface and the debug-log
 * toggle: the handlers the APP topic node (ble/src/ssp2_node.c) dispatches to.
 * Topics (1.8.8):
 *
 *   0x004 ftp/command  set -> select the transport, then dispatch an FTP opcode
 *   0x005 ftp/data     set -> hand a data chunk to the open transport
 *   0x006 ble/log      set -> enable/disable the BLE debug log
 *
 * The FTP layer is a small command router over a per-transport vtable: the first
 * command picks the transport by name ("INTERNAL" vs the default), storing the
 * matching operation table in the FTP context (+0x58). Later commands index that
 * vtable by opcode. Command 0 resets/closes the transfer; ftp/data runs the
 * vtable's data op (slot 6). The transport operation tables and the FTP engine
 * are implemented elsewhere and left extern.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

/* An FTP transport operation: consumes the command payload (message + 5). */
typedef void (*ftp_op_fn)(const uint8_t *cmd);

/* ---- FTP context / transport vtables / engine (RAM + flash) --------------- */
/* g_ftp_ctx+0x58 holds the selected transport's operation table (NULL = closed). */
extern uint8_t   g_ftp_ctx[];          /* 0x2000efc8 */
extern ftp_op_fn g_ftp_vt_internal[];  /* pool 0x58174: the "INTERNAL" transport ops */
extern ftp_op_fn g_ftp_vt_external[];  /* pool 0x58170: the default transport ops */
/* a pointer into the FTP engine struct (the OEM holds it at pool 0x57ae0); the
 * reset path touches fields both before (-8) and after it, so it is modelled as
 * a pointer rather than an array. */
extern uint8_t  *const g_ftp_engine;   /* -> pool 0x57ae0 target */

#define FTP_VT()   (*(ftp_op_fn **)(g_ftp_ctx + 0x58))

/* ---- BLE debug log state (RAM) -------------------------------------------- */
extern uint8_t g_ble_log_enable;   /* 0x20013998 */
extern uint8_t g_ble_log_buf[];    /* 0x20011c68: +0 reset word, +5 active flag */

/* ---- helpers (other modules / vendor) ------------------------------------- */
extern int  ble_memcmp(const void *a, const void *b, unsigned n);  /* 0x7b438 */
extern void k_timer_stop(void *timer);          /* 0x7af10 */
extern void ftp_settings_commit(void *handle);  /* 0x3ca34 */

/* ---- logging -------------------------------------------------------------- */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_ftp_log;        /* 0x58178 (command) */
extern struct vm_log_mod *const g_ftp_data_log;   /* 0x58280 (data) */
extern void vm_log(struct vm_log_mod *m, int level, const char *tok);
extern const char *const g_ftp_bad_cmd_msg;   /* pool 0x5817c */
extern const char *const g_ftp_not_open_msg;  /* pool 0x58284 */

/* =========================================================================
 * od_set_ftp_command  --  0x580d0   (ftp/command, od 0x004 SET)
 *
 * On the first command, pick the transport by name (payload+3, up to 8 bytes):
 * "INTERNAL" selects the internal flash transport, anything else the default.
 * Then dispatch the opcode (payload[0]) to a slot of that transport's vtable.
 * Opcode 0 resets/closes the transfer. Each op receives the command payload.
 * ========================================================================= */
void od_set_ftp_command(const uint8_t *req)
{
    ftp_op_fn *vt;
    ftp_op_fn  op;

    if (FTP_VT() == NULL) {                       /* transport not yet selected */
        unsigned len = *(const uint16_t *)(req + 6);
        if (len > 7)
            len = 8;                              /* "INTERNAL" is 8 bytes */
        FTP_VT() = (ble_memcmp(req + 8, "INTERNAL", len) == 0)
                   ? g_ftp_vt_internal : g_ftp_vt_external;
    }
    vt = FTP_VT();

    switch (req[5]) {
    case 0:                                       /* reset / close */
        k_timer_stop(g_ftp_engine);
        ftp_settings_commit(g_ftp_engine + 0x158);
        *(uint32_t *)(g_ftp_engine + 0x48) = 0;
        *(uint32_t *)(g_ftp_engine + 0x4c) = 0;
        *(g_ftp_engine - 8)                = 0;
        *(uint32_t *)(g_ftp_engine + 0x50) = 0;
        return;
    case 1: op = vt[0]; break;
    case 2: op = vt[1]; break;
    case 3: op = vt[2]; break;
    case 4: op = vt[4]; break;
    case 5: op = vt[5]; break;
    case 6: op = vt[3]; break;
    case 7: op = vt[7]; break;
    case 8: op = vt[8]; break;
    case 9: op = vt[9]; break;
    default:
        if (g_ftp_log->level & 7)
            vm_log(g_ftp_log, 1, g_ftp_bad_cmd_msg);
        return;
    }

    if (op != NULL)
        op(req + 5);
}

/* =========================================================================
 * od_set_ftp_data  --  0x58288   (ftp/data, od 0x005 SET)
 *
 * Hand a data chunk to the open transport's data op (vtable slot 6). Logs when
 * no transfer is open.
 * ========================================================================= */
void od_set_ftp_data(const uint8_t *req)
{
    ftp_op_fn *vt = FTP_VT();

    if (vt != NULL) {
        ftp_op_fn op = vt[6];                     /* vtable + 0x18 */
        if (op != NULL)
            op(req + 5);
    } else if (g_ftp_data_log->level & 7) {
        vm_log(g_ftp_data_log, 1, g_ftp_not_open_msg);
    }
}

/* =========================================================================
 * od_set_ble_log  --  0x57390   (ble/log, od 0x006 SET)
 *
 * Enable or disable the BLE debug log. Enabling resets the log buffer; the
 * active flag (buffer+5) tracks the request either way.
 * ========================================================================= */
void od_set_ble_log(const uint8_t *req)
{
    uint8_t enable = req[5];

    g_ble_log_enable = enable;
    if (enable != 0)
        *(uint32_t *)g_ble_log_buf = 0;           /* reset the buffer */
    g_ble_log_buf[5] = (uint8_t)(enable != 0);
}
