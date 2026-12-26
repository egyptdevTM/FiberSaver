# Win32 C-ABI Contracts

> [العربية (مصر)](ar/win32_contracts.md) | **English**

Authoritative references for every Windows structure accessed directly via `unsafe` or `golang.org/x/sys/windows` `LazyDLL`. Never guess struct sizes or offsets from memory. Every struct added to `internal/winapi/` must have compile-time `unsafe.Sizeof` and `unsafe.Offsetof` assertions guarded by `//go:build windows && amd64`.

## Verified ETW Structures (`evntprov.h`, `relogger.h`, `evntcons.h`)

Source: Microsoft Learn (`EVENT_DESCRIPTOR`, `ETW_BUFFER_CONTEXT`, `EVENT_HEADER`, `EVENT_RECORD`).

### Provider GUID: `Microsoft-Windows-Kernel-Network`
- GUID: `{7dd42a49-5329-4832-8dfd-43d979153a88}`
- **Critical invariant:** Always read `ProcessId` from the event payload (`UserData`), never from `EVENT_HEADER.ProcessId`, because Windows logs asynchronous network completions on separate worker threads.

### `EVENT_DESCRIPTOR` (16 bytes, align 8)
```c
typedef struct _EVENT_DESCRIPTOR {
  USHORT    Id;       // offset 0
  UCHAR     Version;  // offset 2
  UCHAR     Channel;  // offset 3
  UCHAR     Level;    // offset 4
  UCHAR     Opcode;   // offset 5
  USHORT    Task;     // offset 6
  ULONGLONG Keyword;  // offset 8
} EVENT_DESCRIPTOR;
```

### `ETW_BUFFER_CONTEXT` (4 bytes, align 2)
```c
typedef struct _ETW_BUFFER_CONTEXT {
  union {
    struct {
      UCHAR ProcessorNumber;
      UCHAR Alignment;
    };
    USHORT ProcessorIndex; // offset 0
  };
  USHORT LoggerId;         // offset 2
} ETW_BUFFER_CONTEXT;
```

### `GUID` (16 bytes, align 4)
```c
typedef struct _GUID {
  ULONG  Data1;    // offset 0
  USHORT Data2;    // offset 4
  USHORT Data3;    // offset 6
  UCHAR  Data4[8]; // offset 8
} GUID;
```

### `EVENT_HEADER` (80 bytes, align 8)
```c
typedef struct _EVENT_HEADER {
  USHORT           Size;            // offset 0
  USHORT           HeaderType;      // offset 2
  USHORT           Flags;           // offset 4
  USHORT           EventProperty;   // offset 6
  ULONG            ThreadId;        // offset 8
  ULONG            ProcessId;       // offset 12 (do NOT use for Kernel-Network attribution)
  LARGE_INTEGER    TimeStamp;       // offset 16
  GUID             ProviderId;      // offset 24
  EVENT_DESCRIPTOR EventDescriptor; // offset 40
  ULONG64          ProcessorTime;   // offset 56 (union with KernelTime + UserTime)
  GUID             ActivityId;      // offset 64
} EVENT_HEADER;
```

### `EVENT_RECORD` on `amd64` (112 bytes, align 8)
```c
typedef struct _EVENT_RECORD {
  EVENT_HEADER       EventHeader;       // offset 0
  ETW_BUFFER_CONTEXT BufferContext;     // offset 80
  USHORT             ExtendedDataCount; // offset 84
  USHORT             UserDataLength;    // offset 86
  PVOID              ExtendedData;      // offset 88
  PVOID              UserData;          // offset 96
  PVOID              UserContext;       // offset 104
} EVENT_RECORD;
```

## Verified IP Helper Structures (`netioapi.h`)

Source: Microsoft Learn (`MIB_IF_TABLE2`, `MIB_IF_ROW2`).

### `MIB_IF_TABLE2`
```c
typedef struct _MIB_IF_TABLE2 {
  ULONG       NumEntries;
  MIB_IF_ROW2 Table[ANY_SIZE];
} MIB_IF_TABLE2;
```
- Populate via `GetIfTable2` and release via `FreeMibTable`.
- Microsoft Learn explicitly notes possible alignment padding between `NumEntries` and `Table[0]`, and between array elements.

### `MIB_IF_ROW2` (verified via `golang.org/x/sys/windows v0.51.0`)
FiberSaver uses `windows.MibIfRow2`, `windows.MibIfTable2`, and `windows.FreeMibTable` directly from `golang.org/x/sys/windows` (loaded safely via `windows.NewLazySystemDLL("iphlpapi.dll")`). No hand-maintained `MIB_IF_ROW2` offsets are written in repository code.

Fields consumed in `internal/winapi/counters_windows.go`:
- `InterfaceLuid`, `InterfaceIndex`, `InterfaceGuid`
- `Alias`, `Description` (`[IF_MAX_STRING_SIZE + 1]uint16`)
- `Type`, `InterfaceAndOperStatusFlags` (bit `0x01` = `HardwareInterface`), `OperStatus` (`1` = up)
- `ReceiveLinkSpeed`, `TransmitLinkSpeed`, `InOctets`, `OutOctets`

## Windows 11 Policy Contracts

| Setting | Path / Command | Save Value | Revert Action | Critical Rule |
|---|---|---|---|---|
| Ethernet Metered | `HKLM\SOFTWARE\Microsoft\DusmSvc\Profiles\<NIC_GUID>\*\UserCost` | `REG_DWORD = 2` | Set `0`, restart `DusmSvc` | Do not rely solely on `DefaultMediaCost`. |
| Wi-Fi Metered | `netsh wlan set profileparameter name="<SSID>" cost=fixed` | `cost=fixed` | `cost=unrestricted` | Verify live via `GetConnectionCost()`. |
| Delivery Optimization | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode` | `REG_DWORD = 0` (or `1` LAN) | Delete or restore backup | Never set `100` (deprecated in Win 11). |
| Microsoft Store | `HKLM\SOFTWARE\Policies\Microsoft\WindowsStore\AutoDownload` | `REG_DWORD = 2` | Delete or restore backup | Keeps manual Store updates working. |
| OneDrive | `HKCU\Software\Microsoft\OneDrive\UserSettingMeteredNetworkEnabled` | `REG_DWORD = 1` | Restore backup or delete | Pauses sync once link is metered. |
| Chrome Preload | `HKLM\SOFTWARE\Policies\Google\Chrome\NetworkPredictionOptions` | `REG_DWORD = 2` | Delete or restore backup | `0` forces preloading on. |
| Edge Preload | `HKLM\SOFTWARE\Policies\Microsoft\Edge\NetworkPredictionOptions` | `REG_DWORD = 2` | Delete or restore backup | `0` forces preloading on. |
| Windows Telemetry (opt-in) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry` | `REG_DWORD = 1` (Home/Pro) or `0` (Ent/Edu) | Delete or restore backup | Optional; note Home/Pro behavior. |
| Search Highlights | `HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search\EnableDynamicContentInWSB` | `REG_DWORD = 0` | Delete or restore backup | Applied in `max-saver`/`strict`. |
| Widgets (`Microsoft\Dsh`) | `HKLM\SOFTWARE\Policies\Microsoft\Dsh\AllowNewsAndInterests` | `REG_DWORD = 0` | Delete or restore backup | Windows protects this key on Win 11 builds (`Access is denied`); excluded from auto-setup. |

## Verified WFP Session Structures (`fwpmtypes.h`, `fwpmu.h`)

Source: Microsoft Learn (`FWPM_DISPLAY_DATA0`, `FWPM_SESSION0`, `FwpmEngineOpen0`, `FwpmEngineClose0`).

- `RPC_C_AUTHN_WINNT = 10`
- `FWPM_SESSION_FLAG_DYNAMIC = 0x00000001` (filters vanish automatically when session closes or process crashes)

### `FWPM_DISPLAY_DATA0` (16 bytes on `amd64`)
```c
typedef struct FWPM_DISPLAY_DATA0_ {
  wchar_t *name;        // offset 0
  wchar_t *description; // offset 8
} FWPM_DISPLAY_DATA0;
```

### `FWPM_SESSION0` (72 bytes on `amd64`)
```c
typedef struct FWPM_SESSION0_ {
  GUID               sessionKey;           // offset 0
  FWPM_DISPLAY_DATA0 displayData;          // offset 16
  UINT32             flags;                // offset 32
  UINT32             txnWaitTimeoutInMSec; // offset 36
  DWORD              processId;            // offset 40 (4B tail pad)
  SID                *sid;                 // offset 48
  wchar_t            *username;            // offset 56
  BOOL               kernelMode;           // offset 64 (4B tail pad)
} FWPM_SESSION0;
```

## Verified `Microsoft-Windows-Kernel-Network` Manifest (Windows 11)
Verified directly via `wevtutil gp Microsoft-Windows-Kernel-Network /ge:true /gm:true`.
- Data-transfer Event IDs: TCPv4 `10`/`11`, TCPv6 `26`/`27`, UDPv4 `42`/`43`, UDPv6 `58`/`59` (Send/Recv).
- Payload (`UserData`) layout: `PID` (`uint32` @ 0), `size` (`uint32` @ 4), `daddr` (4B IPv4 / 16B IPv6 @ 8), `saddr` (4B @ 12 / 16B @ 24), `dport` (BE `uint16` @ 16 / 40), `sport` (BE `uint16` @ 18 / 42).
- Implemented and fixture-tested in `internal/core/etwparse`.

## Verified `FWPM_FILTER0` Layout (`fwpmtypes.h`, `fwptypes.h`)
Source: Microsoft Learn (`FWPM_FILTER0`, `FWPM_FILTER_CONDITION0`, `FWPM_ACTION0`, `FWP_VALUE0`, `FWP_CONDITION_VALUE0`).
- `FWP_BYTE_BLOB`: 16 bytes on `amd64`.
- `FWP_VALUE0` / `FWP_CONDITION_VALUE0`: 16 bytes on `amd64` (`FWP_EMPTY=0`, `FWP_BYTE_BLOB_TYPE=12`, `FWP_MATCH_EQUAL=0`).
- `FWPM_ACTION0`: 20 bytes (`FWP_ACTION_BLOCK=0x00001001`).
- `FWPM_FILTER_CONDITION0`: 40 bytes on `amd64` (`ConditionValue` @ 24).
- `FWPM_FILTER0`: **200 bytes** on `amd64` (`LayerKey` @ 64, `SubLayerKey` @ 80, `Weight` @ 96, `NumFilterConditions` @ 112, `FilterCondition` @ 120, `Action` @ 128, union `Context` [16B, align 8] @ 152, `FilterID` @ 176, `EffectiveWeight` @ 184).
- Layer/condition GUIDs: `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (`{c38d57d1-05a7-4c33-904f-7fbceee60e82}`), `FWPM_LAYER_ALE_AUTH_CONNECT_V6` (`{4a72393b-319f-44bc-84c3-ba54dcb3b6b4}`), `FWPM_CONDITION_ALE_APP_ID` (`{d78e1e87-8644-4ea5-9437-d809ecefc971}`).

## Verified Extended TCP/UDP Owner Tables (`iphlpapi.dll`, Windows 11)
Verified live via `GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL=8)` and `GetExtendedUdpTable(UDP_TABLE_OWNER_PID=1)`.
- `MIB_TCPTABLE_OWNER_MODULE`: `dwNumEntries` @ `0`, 4-byte padding, `table[0]` @ **`8`** (8-byte alignment for `LARGE_INTEGER CreateTimestamp`), row size `160`, `dwState` @ `+0` (`2` = `LISTEN`), `dwLocalPort` @ `+8` (BE `uint16`), `dwOwningPid` @ `+20`.
- `MIB_TCP6TABLE_OWNER_MODULE`: `dwNumEntries` @ `0`, 4-byte padding, `table[0]` @ **`8`**, row size `192`, `dwLocalPort` @ `+20` (BE `uint16`), `dwState` @ `+48` (`2` = `LISTEN`), `dwOwningPid` @ `+52`.
- `MIB_UDPTABLE_OWNER_PID`: `dwNumEntries` @ `0`, `table[0]` @ `4`, row size `12`, `dwLocalPort` @ `+4` (BE `uint16`), `dwOwningPid` @ `+8`.
- `MIB_UDP6TABLE_OWNER_PID`: `dwNumEntries` @ `0`, `table[0]` @ `4`, row size `28`, `dwLocalPort` @ `+20` (BE `uint16`), `dwOwningPid` @ `+24`.

## Verified WinDivert 2.2.2 C-ABI Contract (`windivert.h`)

Source: Official upstream `basil00/Divert` `v2.2.2` `include/windivert.h` (LGPLv3). Loaded dynamically via `windows.NewLazyDLL` only when explicitly opted in, HVCI is OFF, SHA-256 matches, and no kernel anti-cheat is running. Never bundled inside the base installer.

### Layers, Flags, Params, Shutdown
- `WINDIVERT_LAYER_NETWORK = 0`, `WINDIVERT_LAYER_FLOW = 2`
- `WINDIVERT_FLAG_SNIFF = 0x0001`, `WINDIVERT_FLAG_RECV_ONLY = 0x0004`
- `WINDIVERT_PARAM_QUEUE_LENGTH = 0`, `WINDIVERT_PARAM_QUEUE_TIME = 1`, `WINDIVERT_PARAM_QUEUE_SIZE = 2`
- `WINDIVERT_SHUTDOWN_BOTH = 0x3`
- `WINDIVERT_PARAM_QUEUE_LENGTH_MIN = 32`, `WINDIVERT_PARAM_QUEUE_TIME_MIN = 100`, `WINDIVERT_PARAM_QUEUE_SIZE_MIN = 65535`

### `WINDIVERT_ADDRESS` (80 bytes, align 8)
```c
typedef struct {
  INT64  Timestamp;  // offset 0
  UINT32 Flags;      // offset 8 (Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1, UDPChecksum:1, Reserved1:8)
  UINT32 Reserved2;  // offset 12
  union {
    WINDIVERT_DATA_NETWORK Network; // 8 bytes @ offset 16 (IfIdx @ 0, SubIfIdx @ 4)
    WINDIVERT_DATA_FLOW    Flow;    // 64 bytes @ offset 16 (EndpointId @ 0, ParentEndpointId @ 8, ProcessId @ 16, LocalAddr[4] @ 20, RemoteAddr[4] @ 36, LocalPort @ 52, RemotePort @ 54, Protocol @ 56)
    UINT8                  Reserved3[64];
  };
} WINDIVERT_ADDRESS;
```

### Runtime Verification Constants
- Verified with compile-time `unsafe.Sizeof` and `unsafe.Offsetof` assertions in `internal/winapi/windivert_windows.go`.
- `Outbound` direction bit in `WINDIVERT_ADDRESS.Flags`: `1 << 17` (`Layer:8`, `Event:8`, `Sniffed:1`, `Outbound:1`) used for bidirectional `UploadBytes` / `DownloadBytes` tracking.
- `WinDivertDefaultWANFilter` covers both IPv4 and IPv6 while excluding loopback (`127.0.0.0/8`, `::1`), impostor, RFC 1918 LAN, link-local (`169.254.0.0/16`, `fe80::/10`), multicast (`224.0.0.0/4`, `ff00::/8`), broadcast (`255.255.255.255`), and IPv6 ULA (`fc00::/7`).
- Nested Go pointers passed to ETW (`etw_windows.go`) and WFP (`wfp_windows.go`, `wfp_sublayer_windows.go`) syscalls are pinned with `runtime.KeepAlive`.
- `WinDivertHelperCalcChecksums` is called before reinjection via `WinDivertSendEx`.
- Overflow queue uses the dynamic 60 ms sojourn formula `Q_bytes = max(4 * MTU, (R_bps / 8) * 0.060)` (never a fixed 256-packet or 1 MiB queue).
