/*
 * vmtp_can_od.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The `vm` CAN Object-Dictionary receive dispatcher and its reassembly-slot
 * machinery. The CAN RX thread (ble/src/vmtp_can_rx.c) hands every received frame
 * to vmtp_can_od_rx, which decodes the 29-bit identifier, finds the target OD
 * object, reassembles multi-frame messages, and invokes the object's handler.
 *
 * vm CAN OD 29-bit identifier (via ubfx in the OEM):
 *   bits 28..21  (8)  object class   (0xA4 battery, 0xA7 charger, ...)
 *   bits 20..13  (8)  node id        (source sub-ECU)
 *   bits 12..5   (8)  object id
 *   bits  4..0   (5)  bit 4 = multi-frame flag, bits 2..0 (or 3..0) = fragment seq
 *
 * Two tables:
 *   - the reassembly slot table in the RX context: 0x20 slots, stride 0x5c. A
 *     slot is addressed from its bound-object field s = ctx + 8 + i*0x5c:
 *       s+0x00 bound object (0 = free)      s+0x08 accumulated length
 *       s+0x04 OD header {class,node,obj}   s+0x0c reassembly payload (<=0x40)
 *       s+0x4c retry   s+0x50 deadline   s+0x54 completion cb   s+0x58 cb arg
 *   - the object registry (g_can_od_registry[], 0x18-byte entries):
 *       +0 class  +1 node  +3 flag  +4 type  +8 total length  +0x14 handler
 *
 * A message up to 8 bytes arrives in one frame; longer messages are fragmented,
 * stored by sequence into a slot's payload, and dispatched when the slot's length
 * reaches the object's total length.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F),
 * verified against the disassembly of vmtp_can_od_rx (0x5db08); not byte-identical.
 * Self-contained: <stdint.h>/<stddef.h> + the externs below.
 */

#include <stdint.h>
#include <stddef.h>

#define N_SLOTS      0x20
#define SLOT_STRIDE  0x5c
#define SLOT_PAYLOAD_MAX 0x40

/* ---- a handler invocation descriptor (the OEM's sp+0x18 block) ------------ */
struct can_od_msg {
    const void *data;   /* +0x00 payload pointer */
    int         len;    /* +0x04 payload length */
    uint32_t    zero;   /* +0x08 (always 0 here) */
    uint32_t    arg;    /* +0x0c slot user-arg */
};

/* An OD object handler: fn(ctx, registry_entry, od_header[3], msg). Read the
 * stored pointer directly as a function pointer (no object->function cast). */
typedef int (*can_od_handler)(void *ctx, void *reg,
                              const uint8_t *hdr, struct can_od_msg *msg);
#define HANDLER_AT(p, off)  (*(can_od_handler *)((uint8_t *)(p) + (off)))

/* ---- reassembly slot accessors (s = ctx + 8 + i*0x5c) --------------------- */
#define SLOT(ctx, i)     ((uint8_t *)(ctx) + 8 + (i) * SLOT_STRIDE)
#define SLOT_OBJ(s)      (*(void    **)(s))
#define SLOT_HDR(s)      ((s) + 4)
#define SLOT_LEN(s)      (*(uint32_t *)((s) + 8))
#define SLOT_PAYLOAD(s)  ((s) + 0xc)
#define SLOT_ARG(s)      (*(uint32_t *)((s) + 0x58))

/* ---- registry entry accessors --------------------------------------------- */
#define REG_CLASS(r)   ((r)[0])
#define REG_NODE(r)    ((r)[1])
#define REG_FLAG(r)    ((r)[3])
#define REG_TYPE(r)    ((r)[4])
#define REG_LEN(r)     (*(uint32_t *)((r) + 8))

/* The object registry table (flash), [base, end). */
extern uint8_t g_can_od_registry[];      /* 0x5dcec -> base */
extern uint8_t g_can_od_registry_end[];  /* 0x5dcf0 -> end  */

/* ---- vendor / sibling helpers --------------------------------------------- */
extern void    *ble_memset(void *d, int c, unsigned n);        /* 0x7b2ba */
extern void    *ble_memcpy(void *d, const void *s, unsigned n);/* 0x7b26a */
extern uint32_t can_od_now_ticks(void);                        /* 0x79c98 */

/* The CAN transmit callback lives in the context vtable at ctx+4:
 * tx(ctx, encoded_id, data, len) -> status. */
typedef int (*can_od_tx_fn)(void *ctx, uint32_t id, const void *data, unsigned len);
#define TX_FN_AT(ctx)  (*(can_od_tx_fn *)((uint8_t *)(ctx) + 4))

/* forward decls */
uint8_t *vmtp_can_od_slot_alloc(void *ctx, void *obj);
int      vmtp_can_od_tx(void *ctx, uint8_t *reg, const uint8_t *hdr,
                        const void *data, unsigned len);  /* 0x79a8e */
void     vmtp_can_od_tick(void *ctx);                     /* 0x79c14 */

/* =========================================================================
 * vmtp_can_od_slot_alloc  --  0x79a54
 *
 * Grab a free reassembly slot (bound object == 0), zero its working area, bind
 * the object, seed the retry count (obj+0x10) and the deadline (now + obj+0xc).
 * Returns the slot pointer, or NULL if the table is full.
 * ========================================================================= */
uint8_t *vmtp_can_od_slot_alloc(void *ctx, void *obj)
{
    uint8_t *found = NULL;
    int i;

    for (i = 0; i < N_SLOTS; i++) {
        uint8_t *s = SLOT(ctx, i);
        if (SLOT_OBJ(s) == NULL)
            found = s;
    }
    if (found != NULL) {
        ble_memset(found + 4, 0, 0x58);
        SLOT_OBJ(found) = obj;
        found[0x4c] = *((uint8_t *)obj + 0x10);                 /* retry config */
        *(uint32_t *)(found + 0x50) =
            *(uint32_t *)((uint8_t *)obj + 0xc) + can_od_now_ticks();
    }
    return found;
}

/* =========================================================================
 * vmtp_can_od_slot_fail  --  0x79a2e
 *
 * Complete a slot with an error: invoke its completion callback (if any) with an
 * empty payload carrying the error code, then free the slot.
 * ========================================================================= */
void vmtp_can_od_slot_fail(void *ctx, uint8_t *s, int err)
{
    can_od_handler h = HANDLER_AT(s, 0x54);

    if (h != NULL) {
        struct can_od_msg desc;
        desc.data = NULL;
        desc.len  = 0;
        desc.zero = (uint32_t)err;
        desc.arg  = SLOT_ARG(s);
        h(ctx, SLOT_OBJ(s), SLOT_HDR(s), &desc);
    }
    SLOT_OBJ(s) = NULL;
}

/* =========================================================================
 * vmtp_can_od_rx  --  0x5db08
 *
 * Receive dispatcher. Decode the 29-bit id, locate the target (an in-progress
 * reassembly slot or a registry entry), and dispatch:
 *   - type 1 "flush" frames close an in-progress transfer and run its handler;
 *   - single-frame objects (len <= 8) dispatch directly;
 *   - multi-frame objects accumulate fragments into a slot and dispatch on
 *     completion.
 * Returns 0, or a negative error (-2 unknown object, -0x16 bad sequence,
 * -0xc no slot / overflow).
 * ========================================================================= */
int vmtp_can_od_rx(void *ctx, uint32_t id, const void *data, int len)
{
    uint8_t  cls  = (uint8_t)((id >> 0x15) & 0xff);
    uint8_t  node = (uint8_t)((id >> 0x0d) & 0xff);
    uint8_t  obj  = (uint8_t)((id >> 0x05) & 0xff);
    uint8_t  low  = (uint8_t)(id & 0xff);
    uint8_t  hdr[3];
    uint8_t  frame[8];
    uint8_t *s = NULL;     /* matched reassembly slot, or NULL */
    uint8_t *reg;          /* matched registry/object entry */
    struct can_od_msg desc;
    can_od_handler h;
    int i, rc;

    hdr[0] = cls;
    hdr[1] = node;
    hdr[2] = obj;

    /* 1. an in-progress reassembly for this OD address? */
    for (i = 0; i < N_SLOTS; i++) {
        uint8_t *si = SLOT(ctx, i);
        void *bound = SLOT_OBJ(si);
        if (bound != NULL && si[6] == obj && si[5] == node && si[4] == cls) {
            s   = si;
            reg = bound;
            goto dispatch;
        }
    }

    /* 2. else find the object in the registry (by node, then class or the
     * wildcard class 0 matching the context's own class). */
    for (reg = g_can_od_registry; reg < g_can_od_registry_end; reg += 0x18) {
        if (REG_NODE(reg) != node)
            continue;
        if (REG_CLASS(reg) == cls)
            goto dispatch;                        /* exact match */
        if (REG_CLASS(reg) == 0 && *(uint8_t *)ctx == cls)
            goto dispatch;                        /* wildcard */
    }
    return -2;                                     /* unknown object */

dispatch:
    ble_memcpy(frame, data, 8);                    /* copy the 8-byte frame */
    desc.data = frame;
    desc.len  = len;
    desc.zero = 0;
    desc.arg  = 0;

    /* type 1 with flag 0: flush an in-progress transfer bound to this object. */
    if (REG_TYPE(reg) == 1 && REG_FLAG(reg) == 0) {
        ble_memset(&desc, 0, sizeof desc);
        for (i = 0; i < N_SLOTS; i++) {
            uint8_t *si = SLOT(ctx, i);
            if (SLOT_OBJ(si) == reg) {
                h = HANDLER_AT(si, 0x54);
                if (h == NULL)
                    h = HANDLER_AT(reg, 0x14);
                if (h != NULL)
                    h(ctx, reg, hdr, &desc);
                SLOT_OBJ(si) = NULL;
                return 0;
            }
        }
        return -2;
    }

    /* type 0 remote/request frame (multi-frame flag set): direct handler call. */
    if (REG_TYPE(reg) == 0 && (low & 0x10)) {
        h = HANDLER_AT(reg, 0x14);
        if (h != NULL)
            h(ctx, reg, hdr, &desc);
        return 0;
    }

    if (REG_LEN(reg) <= 8) {
        /* single-frame object */
        if ((low & 7) != 0)
            return -0x16;                          /* sequence must be 0 */

        if (s != NULL) {
            h = HANDLER_AT(s, 0x54);
            if (h != NULL) {
                desc.arg = SLOT_ARG(s);
                rc = h(ctx, reg, hdr, &desc);
                SLOT_OBJ(s) = NULL;
                if (rc != 0)
                    return 0;
                goto ack;
            }
            h = HANDLER_AT(reg, 0x14);
            if (h == NULL) {
                SLOT_OBJ(s) = NULL;
                goto ack;
            }
            rc = h(ctx, reg, hdr, &desc);
            SLOT_OBJ(s) = NULL;
            if (rc != 0)
                return 0;
            goto ack;
        }

        h = HANDLER_AT(reg, 0x14);
        if (h != NULL) {
            rc = h(ctx, reg, hdr, &desc);
            if (rc != 0)
                return 0;
        }
        goto ack;
    }

    /* multi-frame object: reassemble fragments by sequence. */
    if (s == NULL) {
        s = vmtp_can_od_slot_alloc(ctx, reg);
        if (s == NULL)
            return -0xc;
        s[4] = hdr[0];
        s[5] = hdr[1];
        s[6] = hdr[2];
    }
    if (SLOT_LEN(s) + (uint32_t)len > SLOT_PAYLOAD_MAX)
        return -0xc;

    {
        uint8_t seq = (REG_TYPE(reg) == 2) ? (uint8_t)(low & 0xf)
                                           : (uint8_t)(low & 7);
        ble_memcpy(SLOT_PAYLOAD(s) + seq * 8, data, (unsigned)len);
    }
    SLOT_LEN(s) += (uint32_t)len;
    if (SLOT_LEN(s) != REG_LEN(reg))
        return 0;                                  /* not complete yet */

    /* complete: dispatch the reassembled message. */
    desc.data = SLOT_PAYLOAD(s);
    desc.len  = (int)SLOT_LEN(s);
    desc.arg  = SLOT_ARG(s);
    h = HANDLER_AT(s, 0x54);
    if (h == NULL)
        h = HANDLER_AT(reg, 0x14);
    if (h == NULL) {
        SLOT_OBJ(s) = NULL;
        goto ack;
    }
    rc = h(ctx, reg, hdr, &desc);
    SLOT_OBJ(s) = NULL;
    if (rc != 0)
        return 0;

ack:
    if (REG_TYPE(reg) == 1)
        vmtp_can_od_tx(ctx, reg, hdr, 0, 0);
    return 0;
}

/* =========================================================================
 * vmtp_can_od_tx  --  0x79a8e
 *
 * Send an OD object over CAN. Encode the 29-bit id from the OD address (the
 * header when supplied, else the registry entry's class/node/object; a zero
 * object falls back to the context's own id at ctx+0), with the flag bit from
 * the object type, and transmit via the context's CAN TX callback (ctx+4).
 * A payload up to 8 bytes is one frame; a longer payload is fragmented into
 * 8-byte frames with an incrementing sequence (modulo 16 for type 2, else 8).
 * Returns the transmit status (stops on the first failing frame).
 * ========================================================================= */
int vmtp_can_od_tx(void *ctx, uint8_t *reg, const uint8_t *hdr,
                   const void *data, unsigned len)
{
    can_od_tx_fn tx  = TX_FN_AT(ctx);
    uint32_t     flg = (REG_TYPE(reg) == 2) ? 0u : (uint32_t)(REG_FLAG(reg) == 0);
    uint8_t      own = *(uint8_t *)ctx;
    uint32_t     off = 0;
    uint32_t     seq = 0;

    if (len < 9) {
        uint8_t  cls  = hdr ? hdr[0] : REG_CLASS(reg);
        uint8_t  node = hdr ? hdr[1] : REG_NODE(reg);
        uint8_t  ob   = hdr ? hdr[2] : reg[2];
        uint32_t object = (ob != 0) ? ob : own;
        uint32_t idf = (object << 5) | (flg << 4)
                     | ((uint32_t)node << 0xd) | ((uint32_t)cls << 0x15);
        return tx(ctx, idf, data, len);
    }

    do {
        uint8_t  cls  = hdr ? hdr[0] : REG_CLASS(reg);
        uint8_t  node = hdr ? hdr[1] : REG_NODE(reg);
        uint8_t  ob   = hdr ? hdr[2] : reg[2];
        uint32_t object = (ob != 0) ? ob : own;
        uint32_t seqflag = seq | (flg << 4);
        uint32_t idf = seqflag | ((uint32_t)node << 0xd)
                     | ((uint32_t)cls << 0x15) | (object << 5);
        uint32_t chunk = len - off;
        int      rc;

        if (chunk > 7)
            chunk = 8;
        rc = tx(ctx, idf, (const uint8_t *)data + off, chunk);
        if (rc != 0)
            return rc;

        off += chunk;
        seqflag += 1;
        if (REG_TYPE(reg) == 2)
            seq = seqflag & 0xf;
        else
            seq = (seq & 0xffffffe8u) | (seqflag & 7);
    } while (off < len);

    return 0;
}

/* =========================================================================
 * vmtp_can_od_tick  --  0x79c14
 *
 * Service pending transfer slots (run each RX loop). For any active slot whose
 * deadline (slot+0x50) has passed: if the object permits retry (obj+3 == 0) and
 * retries remain (slot+0x4c), decrement the retry count, re-arm the deadline
 * (now + obj+0xc) and retransmit the slot's buffered payload (vmtp_can_od_tx);
 * otherwise, or on a failed retransmit, fail the slot (-0x74 timeout).
 * ========================================================================= */
void vmtp_can_od_tick(void *ctx)
{
    uint32_t now = can_od_now_ticks();
    int i;

    for (i = 0; i < N_SLOTS; i++) {
        uint8_t *s   = SLOT(ctx, i);
        uint8_t *obj = SLOT_OBJ(s);

        if (obj != NULL && *(uint32_t *)(s + 0x50) < now) {
            int err;

            if (obj[3] == 0 && s[0x4c] != 0) {
                s[0x4c]--;
                *(uint32_t *)(s + 0x50) = *(uint32_t *)(obj + 0xc) + now;
                err = vmtp_can_od_tx(ctx, obj, SLOT_HDR(s),
                                     SLOT_PAYLOAD(s), SLOT_LEN(s));
                if (err == 0)
                    continue;
            } else {
                err = -0x74;
            }
            vmtp_can_od_slot_fail(ctx, s, err);
        }
    }
}

/* =========================================================================
 * vm_can_od_send  --  0x79b92
 *
 * Public helper to send one OD object over a CAN channel: valid only for a
 * type-2 object, dispatched through vmtp_can_od_tx with the object as its own
 * address (header NULL). Returns -EINVAL for any other object type. Used by
 * od_charger_info_request and od_set_anim_handlebar.
 * ========================================================================= */
int vm_can_od_send(void *ctx, uint8_t *reg, const void *data, unsigned len)
{
    if (REG_TYPE(reg) == 2)
        return vmtp_can_od_tx(ctx, reg, NULL, data, len);
    return -0x16;
}
