# ble — Object-Dictionary command dispatch surface

The ble ECU (the S6 central controller) exposes every phone-BLE / CAN-OD command
as an **Object-Dictionary object** with a *get* (read) and/or *set* (write)
handler. The dispatch table (v1.8.8) lives at **`0x95620`-`0x9598c`** (73 rows,
dispatcher `0x554b4`) as an array of **12-byte entries**:

```c
struct od_entry {
    uint16_t od_id;        /* +0x00 (u16, 2 pad bytes)         */
    uint32_t get_handler;  /* +0x04 Thumb ptr, 0 = no read     */
    uint32_t set_handler;  /* +0x08 Thumb ptr, 0 = no write    */
};
```

The od id is the SSP2 topic id. A message selects every row with its topic; SSP2
type 4 (GET) calls the get handler, type 5 (SET) the set handler. The ble node
sends OWN for every row at start, so the broker routes GET/SET for these topics
here. Topic names, per-role access and payload formats: [`topics.md`](topics.md).

> **Dispatcher reconstructed:** the table-walk dispatcher `app_node_dispatch`
> `0x554b4`, the start-up registration `app_node_attach` `0x555a4` (SUBSCRIBE the
> 8-byte publish table `0x95458`-`0x95620`, OWN the 12-byte get/set table
> `0x95620`-`0x9598c`) and `app_node_detach` `0x55548` are in
> [`../src/ssp2_node.c`](../src/ssp2_node.c). The individual row handlers are in
> `od_dispatch.c` / `vmtp_commands.c` / the subsystem modules (map below).

All ids are 16-bit (`0x001`-`0x284`). The rows marked **ext** below are not OD
entries: they follow the table end and are the settings loader table
`{name, loader, 0}` at `0x9598c` (`audio`, `bell`, `btn`, `color_map`,
`ema_range_params`, `light_thresholds`, `lights`, `motor`).

Topic names of the ids in the table below (1.8.8 dictionary): 0x001 `ble/reset`,
0x002 `ble/ping`, 0x003 `ble/version`, 0x004 `ble/ftp/command`, 0x005
`ble/ftp/data`, 0x006 `ble/log`, 0x008 `ble/hwid`, 0x030-0x032 `info/ecu_id`,
`info/frame_id`, `info/bike_id`, 0x100 `bike/state`, 0x101 `bike/monitor`, 0x10a
`bike/service_mode`, 0x10c `bike/state_operational`, 0x10e `bike/locate`, 0x113
`ride/distance/odo`, 0x114 `ride/distance/trip`, 0x115 `ride/distance/ecu`, 0x118
`ride/settings/walk_assist`, 0x130 `light/state`, 0x131 `light/setting/mode`,
0x132 `light/setting/thresholds`, 0x13a `ambient_sensor/light`, 0x144
`sound/setting/mute`, 0x145 `sound/play`, 0x160 `lock/state`, 0x163
`lock/touch_unlock`, 0x16b `elock/sensor`, 0x191 `special_button/setting/mode`,
0x1b0 `update/upload`, 0x1b1 `update/info`, 0x1b2 `update/install`, 0x1ca
`motor_control/region`, 0x200 `power/state`, 0x202 `power/shipping_mode`, 0x230
`power/control/status`, 0x279 `fmna/version`, 0x280 `fmna/state`. Some handler
names below predate the dictionary and do not match the topic (for example 0x191
is the special button mode, 0x10e is `bike/locate`).

## Decoded map (od → get / set → status)

Addresses below are the OEM handler entry (image base `0xC000`). "done" = already
reconstructed to C (file noted); "pending" = named/recovered only.

| od | get | set | handler(s) | status |
|----|-----|-----|------------|--------|
| 0x004 | - | 0x580d0 | `od_set_ftp_command` | **done** (`od_ftp.c`) |
| 0x005 | - | 0x58288 | `od_set_ftp_data` | **done** (`od_ftp.c`) |
| 0x006 | - | 0x57390 | `od_set_ble_log` | **done** (`od_ftp.c`) |
| 0x008 | 0x77642 | — | (vendor) | vendor |
| 0x030/31/32 | 0x2d56c | 0x6ce18 | `od_get_identity` / `od_set_identity` (ecu/frame/bike id) | **done** (`od_dispatch.c`) |
| 0x100 | 0x27144 | 0x6c6de | `od_cmd_notify_u8` / `od_cmd_elock_set` | **done** (`od_dispatch.c`) |
| 0x101 | 0x2bf34 | 0x2bf34 | `batt_telemetry_dispatch` | done (`batt_telemetry.c`) |
| 0x10a | — | 0x6c6ae | `od_set_elock_evt_0x10a` (elock event pub) | **done** (`od_dispatch.c`) |
| 0x10c | — | 0x27424 | | pending |
| 0x10e | — | 0x6c6a4 | `od_cmd_power_on_0x10e` (wake/power-on) | **done** (`od_dispatch.c`) |
| 0x113-0x115 | 0x6d530 | - | `od_cmd_config_read` (shared; 0x112 has no handler) | **done** (`od_dispatch.c`) |
| 0x113 | 0x6d530 | 0x31fb8 | + set | set pending |
| 0x118 | 0x26b04 | 0x26e10 | `od_get_flag_0x118` / `od_set_flag_0x118` (bool + commit) | **done** (`od_dispatch.c`) |
| 0x130 | 0x2d0c4 | - | `od_get_light_state` | **done** (`od_light.c`) |
| 0x131 | 0x2d0e0 | 0x2d29c | `od_get/set_light_mode` | **done** (`od_light.c`) |
| 0x132 | 0x2d0fc | 0x2d2c4 | `od_get/set_light_thresholds` | **done** (`od_light.c`) |
| 0x13a | 0x6cc38 | - | `od_get_ambient_light` | **done** (`od_misc.c`) |
| 0x144 | 0x26224 | 0x267e8 | `od_get_mode_0x144` / `od_set_mode_0x144` (3-value mode + sound) | **done** (`od_dispatch.c`) |
| 0x145 | — | 0x6c574 | `od_cmd_play_sound` | **done** (`od_dispatch.c`) |
| 0x160 | 0x28558 | 0x6c85a | `od_get/set_lock_state` | **done** (`od_misc.c`) |
| 0x163 | — | 0x284b8 | `vmtp_cmd_elock` | done (`vmtp_commands.c`) |
| 0x16b | 0x28574 | — | `vmtp_cmd_fmna_event` | done (`vmtp_commands.c`) |
| 0x191 | 0x282a8 | 0x282cc | `vmtp_cmd_lockstate_report/set` | done (`vmtp_commands.c`) |
| 0x1b0 | — | 0x2ff30 | `vmtp_cmd_firmware` | done (`vmtp_commands.c`) |
| 0x1b1 | 0x2f550 | — | `vmtp_cmd_version` | done (`vmtp_commands.c`) |
| 0x1b2 | 0x2f120 | 0x2f6b4 | `vmtp_cmd_diag_report/log` | done (`vmtp_commands.c`) |
| 0x1ca | 0x6c63e | — | `od_get_0x1ca` (const getter) | **done** (`od_dispatch.c`) |
| 0x200 | 0x6c898 | — | `ps_power_state_publish` (thunk) | done (power_state) |
| 0x202 | — | 0x6cc32 | `od_cmd_shipping_mode` (cut power) | **done** (`od_dispatch.c`) |
| 0x230 | 0x6c9cc | — | `ps_publish_empty_evt_a` (thunk) | done (power_state) |
| 0x279 | 0x33744 | - | `od_get_fmna_version` | **done** (`od_fmna.c`) |
| 0x280 | 0x338b0 | - | `od_get_fmna_state` (guard -> `app_fmna_app_state_get`) | **done** (`od_fmna.c`) |
| 0x001/002 | — | 0x7761a/0x775fe | (vendor) | vendor |
| 0x003 | 0x55274 | — | | pending |
| **ext** 0x80d85 `audio` | 0x261d0 | | settings loader | pending |
| **ext** 0x815c4 `bell` | 0x26890 | | settings loader | pending |
| **ext** 0x81820 `motor` | 0x269e0 | | settings loader | pending |
| **ext** 0x81c6d `btn` | 0x28298 | | settings loader | pending |
| **ext** 0x83ef5/0x83f0f `lights`/`light_thresholds` | 0x2d040/0x2d050 | | settings loaders | pending |
| **ext** 0x8514b `color_map` | 0x30e24 | | settings loader | pending |
| **ext** 0x85714 `ema_range_params` | 0x32944 | | settings loader | pending |

### Rows missing from the map above (v1.8.8)

Generated from the table at `0x95620`; handler addresses are the even entry.

| od | get | set | topic | status |
|----|-----|-----|-------|--------|
| 0x007 | - | 0x582a0 | `ble/shell` | pending |
| 0x036 | 0x305b4 | 0x305fc | `od_get/set_fmna_provisioning` | **done** (`od_provisioning.c`) |
| 0x037 | - | 0x31ddc | `od_set_factory_reset` | **done** (`od_provisioning.c`) |
| 0x102 | - | 0x6cd5c | `od_set_dtc` (+ `dtc_publish_one` 0x6ccce) | **done** (`od_dtc.c`) |
| 0x103 | 0x2cdb0 | 0x2cd80 | `od_get_dtc_list` / `od_query_dtc` | **done** (`od_dtc.c`) |
| 0x104 | - | 0x6cd70 | `od_clear_dtc` | **done** (`od_dtc.c`) |
| 0x10d | - | 0x3213c | `od_set_welcome` (was `vm_state_restore_distance`) | **done** (`od_provisioning.c`) |
| 0x110 | 0x6c638 | 0x6c66c | `od_get/set_ride_assist` | **done** (`od_ride.c`) |
| 0x112 | - | - | `ride/speed` (owned, publish only) | - |
| 0x116 | - | - | `ride/motor_data` (owned, publish only) | - |
| 0x117 | - | - | `ride/pedal_data` (owned, publish only) | - |
| 0x11a | 0x326f0 | 0x32768 | `od_get/set_range_params` | **done** (`od_ride.c`) |
| 0x13b | 0x6cc6c | - | `od_get_ambient_temp` | **done** (`od_misc.c`) |
| 0x142 | 0x26920 | 0x6c5a8 | `od_get/set_bell` (bell) | **done** (`od_misc.c`) |
| 0x143 | 0x26920 | 0x6c5a8 | `od_get/set_bell` (bell2) | **done** (`od_misc.c`) |
| 0x150 | - | 0x30eec | `od_set_anim_handlebar` | **done** (`od_animation.c`) |
| 0x151 | 0x30e48 | 0x30e80 | `od_get/set_anim_colors` | **done** (`od_animation.c`) |
| 0x162 | 0x316a4 | 0x317cc | `backup_unlock_publish_event` / `od_set_unlock_code` | **done** (`backup_unlock.c`) |
| 0x16a | 0x6c816 | - | `od_get_elock_state` (no-op stub) | **done** (`od_misc.c`) |
| 0x170 | 0x318ac | - | `od_get_alarm_event` | **done** (`od_alarm.c`) |
| 0x171 | 0x28d94 | 0x28e00 | `od_get/set_alarm_sensitivity` | **done** (`od_alarm.c`) |
| 0x172 | 0x31884 | 0x31944 | `od_get/set_alarm_enabled` | **done** (`od_alarm.c`) |
| 0x175 | - | 0x6d4fa | `od_set_alarm_snooze` | **done** (`od_alarm.c`) |
| 0x176 | 0x318c8 | 0x6d4e2 | `od_get/set_alarm_stolen` | **done** (`od_alarm.c`) |
| 0x226 | 0x6cafe | - | `od_battery_info_request` (-> ps_publish_state_evt2) | **done** (`od_battery.c`) |
| 0x227 | 0x6cafe | - | `od_battery_info_request` (shared) | **done** (`od_battery.c`) |
| 0x228 | 0x6cafe | - | `od_battery_info_request` (shared) | **done** (`od_battery.c`) |
| 0x22a | 0x2a70c | - | `od_get_battery_app_soc` | **done** (`od_battery.c`) |
| 0x22b | 0x6cafe | - | `od_battery_info_request` (shared) | **done** (`od_battery.c`) |
| 0x22d | 0x28ee8 | 0x28f10 | `od_get/set_battery_max_charge_soc` | **done** (`od_battery.c`) |
| 0x24b | 0x2a938 | - | `od_charger_info_request` | **done** (`od_battery.c`) |
| 0x260 | 0x2af2c | - | `power/backup_battery/state` | pending |
| 0x281 | 0x336f4 | 0x33d38 | `od_get/set_fmna_enabled` | **done** (`od_fmna.c`) |
| 0x283 | - | 0x33674 | `od_set_fmna_factory_reset` | **done** (`od_fmna.c`) |
| 0x284 | 0x33720 | 0x6d5bc | `od_get/set_fmna_feature_enabled` | **done** (`od_fmna.c`) |

## Recovered this pass (`od_dispatch.c`)

Reached only via the table (no CALL xref) → `create_function` + reconstruct:
- **`od_cmd_play_sound`** `0x6c574` (od 0x145 write) — reset player, mark busy
  unless in the no-latch table, `audio_enqueue_play_cmd`.
- **`od_cmd_elock_set`** `0x6c6de` (od 0x100 write) — drive the elock FSM to
  `req[5]` via the per-state callback table (stride 0x34, cb @+0x30).
- **`od_cmd_config_read`** `0x6d530` (od 0x113-0x115 read): shared u32 config
  getter → publish + submit.
- **`od_cmd_notify_u8`** `0x27144` (od 0x100 read, via thunk 0x6c6aa) — publish a
  stored byte (AEM chan1/id 0x100).
- **`od_get_identity`** `0x2d56c` / **`od_set_identity`** `0x6ce18` (od 0x30/0x31/0x32)
  — the ecu_id / frame_id / bike_id objects; response = `[checksum:2 | id:16]`, set
  stores then echoes. **Cross-confirms the modem**: these are exactly the values the
  modem bridges out as `info/ecu_id`(0x30) / `info/frame_id`(0x31) / `info/bike_id`(0x32)
  — same topic-codes (see `modem/docs/progress.md` + the `s6-modem-topic-dictionary`
  memory). 0x32 stores via the already-named `vm_identity_load_id`.

## Recovered this pass (`od_alarm.c`) — theft-alarm surface

The alarm OD command surface (topics 0x170-0x176), reached only via the dispatch
table → `create_function` + reconstruct. Each setter writes a backing global,
persists it (`settings_store` 0x38234), echoes via the getter, and plays a
confirmation sound:
- **`od_get/set_alarm_enabled`** `0x31884` / `0x31944` (0x172) — `g_alarm_enabled`
  `@0x20003102`. (The set handler was the generic `audio_play_on_config_event`.)
- **`od_get/set_alarm_sensitivity`** `0x28d94` / `0x28e00` (0x171) — u16
  `@0x200030e4`; set also pushes to the motion sensor (`alarm_sensor_apply`
  `0x5cb58`).
- **`od_get_alarm_event`** `0x318ac` (0x170) — the 9-byte event record
  `@0x200135b6`.
- **`od_get/set_alarm_stolen`** `0x318c8` / `0x6d4e2` (0x176) — `g_alarm_stolen`
  `@0x200135b5`; set drives `alarm_stolen_set` (which also disables FMNA).
- **`od_set_alarm_snooze`** `0x6d4fa` (0x175) — arms the shared auto-sleep timer
  (`inactivity_timer_set` 0x319f8) then `clear_event_and_sleep` 0x31a50 (zeros the
  event record, powers off if unplugged). Both are shared with the elock/power-on
  paths, so they are named but left extern, not owned by `od_alarm.c`.

Also named the shared OD publish helper **`od_build_publish`** `0x6d4be`
(`ssp2_msg_alloc` PUBLISH + copy payload) and **`settings_store`** `0x38234`.

## Recovered (`od_fmna.c`) — Apple Find My surface

The FMNA OD command surface (topics 0x279-0x284), reached only via the dispatch
table → `create_function` + reconstruct. One tri-state flag backs the whole
surface: **`g_fmna_enabled`** `@0x200135e3` (0xff = uninitialised, 0 = off,
1 = on), so both `fmna/setting/enabled` (0x281) and `fmna/feature/enabled` (0x284)
are redundant aliases that read/write it through `fmna_set_enabled`.
- **`od_get_fmna_version`** `0x33744` (0x279) — version code + 256-byte descriptor.
- **`od_get_fmna_state`** `0x280` — a guarded entry (`if enabled`) into the
  existing `app_fmna_app_state_get` `0x338c4` (publishes [stolen, +3 bytes]); its
  table entry `0x338b0` is a secondary entry, not a standalone function.
- **`od_get/set_fmna_enabled`** `0x336f4` / `0x33d38` (0x281) and
  **`od_get/set_fmna_feature_enabled`** `0x33720` / `0x6d5bc` (0x284).
- **`od_set_fmna_factory_reset`** `0x33674` (0x283).

Plus two VanMoof engine actions the handlers drive, reconstructed in the same TU:
- **`fmna_set_enabled`** `0x33ce4` — persist the flag ("fmna_en"), enable
  (`fmna_app_enable`) / disable (**`fmna_app_disable`** `0x6d5aa`) the FMNA app,
  play `/audio/53_findmy_enabled.wav` or `/audio/54_findmy_disabled.wav`.
- **`fmna_factory_reset`** `0x62538` — refused in stolen mode (-EACCES =
  `fmna_stolen_mode_get` != 0), else prepare (0x38500) + commit (0x61ee0).

Also named the second OD publish helper **`od_build_publish2`** `0x6d586` (a
byte-identical twin of `od_build_publish` 0x6d4be the FMNA getters call).

## Recovered (`od_battery.c`) — battery/charger reader surface

The power/battery and power/charger OD readers (topics 0x226-0x24b), reached only
via the dispatch table → `create_function` + reconstruct. Thin accessors over the
state the batt_mgmt / power_state engines maintain:
- **`od_battery_info_request`** `0x6cafe` — the shared handler for
  cell/health/lifetime/info_request (0x226/0x227/0x228/0x22b); a thunk to
  `ps_publish_state_evt2(0x40)` (publishes the battery state blob).
- **`od_get_battery_app_soc`** `0x2a70c` (0x22a) — `g_batt_app_soc` @0x200030e7.
- **`od_get/set_battery_max_charge_soc`** `0x28ee8` / `0x28f10` (0x22d) — the
  max-charge-% limit at `g_batt_mgmt+0x58` (@0x2000a188); set validates 0..100,
  persists, echoes, and applies (0x267d8).
- **`od_charger_info_request`** `0x2a938` (0x24b) — unlike the others, sends an OD
  info-request to the charger over CAN (`vm_can_od_send` 0x79b92) rather than
  publishing locally.

Also named the third OD publish helper **`od_build_publish3`** `0x6c9d6` (a
NULL-tolerant twin of `od_build_publish`). (0x260 power/backup_battery/state ->
0x2af2c is `ps_charge_status_refresh`, already in power_state_smf.c.)

## Recovered (`od_dtc.c`) — DTC read/clear surface

The diagnostic-trouble-code OD handlers (topics 0x102-0x104), reached only via the
dispatch table → `create_function` + reconstruct. They are the phone-facing API
over the active-DTC container (`g_dtc_container` @0x200021ac); the code->name
decode is in [`dtc-codes.md`](dtc-codes.md).
- **`od_get_dtc_list`** `0x2cdb0` (0x103 GET, the substantive one): iterate the
  container into a count-prefixed array of up to 127 u16 codes, publish the fixed
  0x102-byte blob `[count:2][codes:254][overflow:2]`; >127 DTCs sets count 0x80 +
  an 0xff00 trailer.
- **`od_query_dtc`** `0x2cd80` (0x103 SET): look up one DTC by 32-bit code
  (container vtable+0x10) and publish its detail via **`dtc_publish_one`**
  `0x6ccce` (a 13-byte record on topic 0x102).
- **`od_set_dtc`** `0x6cd5c` (0x102 SET): inject a DTC (`dtc_set`) or forward an OD
  object over CAN (`ps_canbus_od_send`), per payload byte[2].
- **`od_clear_dtc`** `0x6cd70` (0x104 SET): **`dtc_clear_all`** `0x2cf34` then echo
  the empty list.

The container's internal iterator (0x28-byte state its vtable[0] primes) and the
lookup method are modelled as externs rather than reproducing private offsets.

## Recovered (`od_animation.c` + `backup_unlock.c`) — LED animation + lock code

LED animation (topics 0x150/0x151) and the lock-code write (0x162), reached only
via the dispatch table → `create_function` + reconstruct.
- **`od_set_anim_handlebar`** `0x30eec` (0x150, the substantive one): upload an
  LED animation to the handlebar over CAN. Payload [5]=format, [6]=play param,
  [7..8]=byte count (multiple of 8), [9..]=8-byte frames. Powers on the actuator,
  writes a clear frame, streams each frame (`vm_can_od_send`), sends a play
  command (`od_read_request`), powers off. (`od_animation.c`)
- **`od_get/set_anim_colors`** `0x30e48` / `0x30e80` (0x151): the 16-byte colour
  config (`g_anim_colors` @0x200021c0, 4 x u32); set persists via
  `settings_write_key` (0x574c8) and echoes. (`od_animation.c`)
- **`od_set_unlock_code`** `0x317cc` (0x162 SET): store the backup-unlock code
  (`backup_unlock_store_code`), echo whether a code is set, play
  /audio/12_setting.wav. Added to `backup_unlock.c` (its GET side,
  `backup_unlock_publish_event` 0x316a4, was already there and reveals only the
  code-set flag, never the code).

Also renamed the shared CAN send **`vm_can_od_send`** `0x79b92` (used by the
charger info-request and the handlebar uploader) and the transaction settings
writer **`settings_write_key`** `0x574c8`.

## Recovered (`od_ride.c`) — ride settings

The ride-settings OD handlers (topics 0x110/0x11a), reached only via the dispatch
table → `create_function` + reconstruct.
- **`od_get/set_ride_assist`** `0x6c638` / `0x6c66c` (0x110): the pedal-assist
  level (`g_ride_assist` @0x200030e2, 0..4); set validates, applies
  (`ride_assist_apply` 0x26ca8), echoes. The handlers tweak the publish header's
  qos/retain bits (clear on GET, set retain on the SET echo).
- **`od_get/set_range_params`** `0x326f0` / `0x32768` (0x11a): a 40-byte (10 x u32)
  EMA range-estimator parameter block (`g_range_params` @0x200fee4); set
  recomputes (`range_params_apply` 0x32748) and plays the setting-saved sound.

Also named a 4th `od_build_publish` twin (**`od_build_publish4`** `0x6c614`) and
corrected **`play_setting_saved`** `0x267d8`: it plays the generic "setting saved"
sound (shared by range-params and max_charge_soc writes), not a battery-specific
apply as od_battery.c first had it.

## Recovered (`od_misc.c`) — ambient sensors, lock/elock state, bell

The remaining thin OD accessors, reached only via the dispatch table →
`create_function` + reconstruct:
- **`od_get_ambient_light`** `0x6cc38` (0x13a): read the light sensor
  (`ambient_light_read` 0x2b798), scale (0x7b606), publish.
- **`od_get_ambient_temp`** `0x6cc6c` (0x13b): publish `ps_charge_readiness` as the
  temperature word.
- **`od_get_elock_state`** `0x6c816` (0x16a): a no-op stub (elock state is
  published from `elock_report.c`, not this read).
- **`od_get/set_lock_state`** `0x28558` / `0x6c85a` (0x160): `g_lock_state`
  @0x20013226; the SET drives the lock FSM (`elock_report_lock_state`) and, on an
  unlock, timestamps (`uptime_ticks`) and sends an unlock event over CAN.
- **`od_get/set_bell`** `0x26920` / `0x6c5a8` (0x142 bell + 0x143 bell2, one pair of
  handlers): the bell index (`g_bell_indices` @0x200131de); the SET selects via
  `audio_set_bell_index` and previews via `audio_play_current_bell`.

Also named a 5th `od_build_publish` twin (**`od_build_publish5`** `0x6c818`) and
the Zephyr **`uptime_ticks`** `0x64484`. With this, the OEM carries five
byte-identical `od_build_publish` copies (0x6d4be / 0x6d586 / 0x6c9d6 / 0x6c614 /
0x6c818).

## Recovered (`od_light.c`) — light settings

The bike-light OD handlers (topics 0x130/0x131/0x132). Two were previously named
with the generic `config_0x13x` convention; renamed to the light topics and
reconstructed:
- **`od_get_light_state`** `0x2d0c4` (0x130): publish the 4-byte light state
  (`g_light_state` @0x200132ce, read-only).
- **`od_get/set_light_mode`** `0x2d0e0` / `0x2d29c` (0x131): u16 mode
  (`g_light_mode` @0x200030ed); set applies via the light engine
  (0x2b864/0x2d238/0x2d118), echoes, plays setting-saved.
- **`od_get/set_light_thresholds`** `0x2d0fc` / `0x2d2c4` (0x132): 4-byte day/night
  thresholds (`g_light_thresholds` @0x200030e9); set applies, persists
  (`settings_write_key`), echoes, plays setting-saved.

Also named a 6th `od_build_publish` twin (**`od_build_publish6`** `0x6cd98`).

## Recovered (`od_provisioning.c`) — provisioning / lifecycle

Bike setup, reset and welcome (topics 0x036/0x037/0x10d), reached only via the
dispatch table → `create_function` + reconstruct.
- **`od_get/set_fmna_provisioning`** `0x305b4` / `0x305fc` (0x036): the SET is the
  substantive one, provisioning the Apple Find My accessory by validating and
  saving the UUID ("fmna_provisioning_998", 16B), token ("..._999", padded to
  1024B) and optional serial ("..._997", 16B) to settings, publishing 0/1.
- **`od_set_factory_reset`** `0x31ddc` (0x037): on confirmation value 1, wipes
  settings (0x57538), per-user state (0x2daf4), DTCs (`dtc_clear_all`) and FMNA
  (`fmna_factory_reset`), then reboots (0x636b4).
- **`od_set_welcome`** `0x3213c` (0x10d): plays the welcome cue. **Correction:** it
  was named `vm_state_restore_distance`, a misnomer (no xrefs; reached only via the
  OD table); renamed to `od_set_welcome`.

## Recovered (`od_ftp.c`) — file transfer + debug log

The FTP command surface and the debug-log toggle (topics 0x004/0x005/0x006):
- **`od_set_ftp_command`** `0x580d0` (0x004, the substantive one): a command router.
  The first command selects the transport by name ("INTERNAL" via `ble_memcmp`
  0x7b438, else the default) and stores its op vtable in the FTP ctx
  (`g_ftp_ctx+0x58` @0x2000efc8); later commands index that vtable by opcode
  (payload[0]). Opcode 0 resets/closes (cancel timer, commit, clear state).
- **`od_set_ftp_data`** `0x58288` (0x005): runs the transport's data op (vtable
  slot 6 / +0x18) on the chunk.
- **`od_set_ble_log`** `0x57390` (0x006): enable/disable the BLE debug log
  (`g_ble_log_enable` @0x20013998).

Note: `0x7b438` is a bounded byte compare (**`ble_strncmp`**), matching the
"memcmp 0x7b438 pattern"; `backup_unlock.c` had externed it as `record_field_get`
(a mislabel), now corrected to `ble_strncmp` in both the C and Ghidra.

## Remaining

The **ext** rows are the settings loader table, not OD objects (e.g. 0x261d0,
named `shell_cmd_audio_set`, is the loader for the `audio` setting). Besides the
35 rows in "Rows missing from the map above", the remainder is ~15 handlers in
the table: the thin `0x6cxxx` accessors (config get/set into globals: 0x004/5/6,
0x10a/c/e, 0x1ca, 0x200, 0x202, 0x230, 0x13a) plus a few `0x2xxxx`/`0x2d0xx`
config objects (0x113 set, 0x131/132 set, 0x160, 0x279/0x280). Recover the same
way (create_function at the even address, decompile, reconstruct). The
high-value, side-effecting command objects (identity, elock, lock-state, firmware,
version, diag, battery telemetry, audio, the 0x118/0x144 settings) are all done.
