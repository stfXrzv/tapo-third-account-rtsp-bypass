# The `-29010 "Request is not valid before onboarding"` lock — and how to clear it

Some cameras answer `setThirdAccount` with error `-29010` and keep `:554`
closed even though they are on your LAN and bound to a TP-Link account.
Reversed from firmware 1.5.7 `/rootfs/bin/main` (MIPS32, Ghidra):

## Root cause

```
is_onboarding_finished() = ds_read("/system/onboarding_status")[0] != 0
```

The flag is written by an internal finalizer (calls
`wlan_manager_commit_config` + `set_onboarding_finished` + writes the
bind record from factory data). The finalizer runs inside the
**onboarding task's state machine**, which only advances after a real
WiFi association transition — not after the cloud bind.

So cameras that were bound to an account but never finished the local
onboarding sequence (e.g. migrated routers, partial resets) stay at
`flag=0` forever, and `bindToCloud` can't help (it fails `-29121`
because the cloud task is idle/dead).

## The fix — one OpenAPI call

`connectAp` forces the onboarding task through a real re-association,
which hits the finalizer and writes `flag=1` locally. **No cloud, no
reset, no config loss.**

CRITICAL — the params must be **flat**. The `connectAp` handler takes
`params` directly as the connect object and wraps it itself into
`{"onboarding":{"connect":{...,"pwd_encrypted":0}}}`. If you send a
nested `{"onboarding":{"connect":{...}}}` the camera parses an empty
connect object and returns `-40209` ("param invalid").

Required fields (parser `FUN_0067c924`):

| field | type | required |
|---|---|---|
| `ssid` | string ≤32 | yes |
| `bssid` | string ≤18 | optional — **omit it to force a fresh re-association** |
| `auth` | int | yes — 4 = WPA2-PSK (use whatever `scanApList` reports for your AP) |
| `password` | string | when auth ≥ 1 |
| `encryption` | int | optional, default 3 |

```json
{"method":"connectAp",
 "params":{"ssid":"YourWiFi","auth":4,"password":"YourWpaPassword"}}
```

- `errCode:0` → camera briefly drops (~5–15 s), re-associates, flag=1
- `getConnectStatus` returns `{"status":1}` when joined
- then `setThirdAccount` works normally

## Camera in AP/setup mode (e.g. after a reset)

Same call also serves as a fully **app-less WiFi join**:

1. Connect your machine to the camera's own AP (`Tapo_Cam_XXXX`, where
   XXXX = last 4 of the MAC). The C200 setup AP lives at `192.168.191.1`.
2. `connectAp` with flat params `{ssid, bssid, auth, password}` on
   `192.168.191.1:10443` — this time include the real BSSID for a
   deterministic join.
3. `getConnectStatus` → `status:1` → camera appears on your LAN,
   onboarding flag set.

## Scripts

- `fix_onboarding.py <ip> <mac> <ssid> <wpa>` — the no-bssid trick on a
  LAN camera
- AP-mode rejoin flow is described above (same call, on the AP IP)
