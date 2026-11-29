/*
 * vmtp_can_rx.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The CAN receive thread of the ble ECU's `vm` CAN Object-Dictionary transport.
 * The ble ECU is the bike's CAN master: every sub-ECU (battery, charger, elock,
 * power, lights, handlebar, motor) talks the `vm` protocol over the CAN bus
 * (29-bit extended IDs, an OD address model). This thread drains received frames
 * and hands each to the OD receive dispatcher.
 *
 * vm CAN OD 29-bit identifier layout (decoded from vmtp_can_od_rx):
 *   bits 28..21  (8)  object class   (e.g. 0xA4 battery, 0xA7 charger)
 *   bits 20..13  (8)  node id        (the source sub-ECU)
 *   bits 12..5   (8)  object id       (the OD object within the class)
 *   bits  4..0   (5)  bit 4 = multi-frame flag, bits 2..0 = fragment sequence
 *
 * A message longer than 8 bytes is split across frames: the receiver allocates a
 * reassembly slot (vmtp_can_od_slot_alloc), accumulates fragments by sequence
 * into the slot (a 0x5c-byte entry: bound object @+0, OD header @+4, length @+8,
 * payload @+0xc, retry @+0x4c, deadline @+0x50, completion cb @+0x54), and
 * dispatches the object's handler once complete; vmtp_can_od_tick retransmits or
 * fails (vmtp_can_od_slot_fail) slots whose deadline expires.
 *
 * This translation unit reconstructs the receive thread. The rest of the vm CAN
 * OD transport is in ble/src/vmtp_can_od.c: the dispatcher (vmtp_can_od_rx
 * 0x5db08), the slot machinery (vmtp_can_od_slot_alloc 0x79a54,
 * vmtp_can_od_slot_fail 0x79a2e), the frame encoder (vmtp_can_od_tx 0x79a8e) and
 * the retransmit/timeout service (vmtp_can_od_tick 0x79c14).
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 */

#include <stdint.h>
#include <stddef.h>

#define CAN_RX_POLL_MS   0xccd    /* msgq receive timeout (~3.3 s) */

/* ---- CAN OD context (RAM) ------------------------------------------------- */
/* The context holds the 0x20-entry reassembly slot table (from +8), then the
 * driver objects: the RX message queue (+0xc48) and the RX frame counter
 * (+0xc54). Modelled by byte offset. */
extern uint8_t g_can_od_ctx[];           /* passed to the thread as its arg */
#define CTX_RX_MSGQ(c)    ((uint8_t *)(c) + 0xc48)
#define CTX_RX_COUNT(c)   (*(uint32_t *)((uint8_t *)(c) + 0xc54))

/* ---- a received CAN OD frame (msgq element, 16 bytes) --------------------- */
struct can_od_frame {
    uint32_t id;         /* +0: 29-bit vm OD identifier */
    uint32_t len_flags;  /* +4: low byte = payload length */
    uint8_t  data[8];    /* +8: frame payload */
};

/* ---- OD transport (recovered + named; reconstruction deferred) ------------ */
extern int  vmtp_can_od_rx(void *ctx, uint32_t id, const void *data, int len); /* 0x5db08 */
extern void vmtp_can_od_tick(void *ctx);                                       /* 0x79c14 */

/* ---- vendor (Zephyr) ------------------------------------------------------ */
extern int  can_od_msgq_get(void *msgq, void *out, uint32_t timeout_ms);  /* 0x63064 */
extern void vmtp_can_frame_release(void *frame);                          /* 0x79cb2 (no-op) */

/* =========================================================================
 * vmtp_can_rx_thread  --  0x79cb4
 *
 * The CAN receive loop: block on the RX message queue; on a received frame,
 * dispatch it to the OD receiver (vmtp_can_od_rx) with the decoded id, payload
 * and length, bump the RX counter, and release the frame. Service the reassembly
 * timeouts (vmtp_can_od_tick) every pass, received frame or not.
 * ========================================================================= */
void vmtp_can_rx_thread(void *ctx, uint32_t a1, void *a2, void *a3)
{
    struct can_od_frame frame;

    (void)a1;
    (void)a2;
    (void)a3;

    for (;;) {
        if (can_od_msgq_get(CTX_RX_MSGQ(ctx), &frame, CAN_RX_POLL_MS) == 0) {
            vmtp_can_od_rx(ctx, frame.id, frame.data, (int)(frame.len_flags & 0xff));
            CTX_RX_COUNT(ctx)++;
            vmtp_can_frame_release(&frame);
        }
        vmtp_can_od_tick(ctx);
    }
}
