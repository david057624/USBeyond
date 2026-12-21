# A15 SecureROM claim audit

Target: iPhone14,4 / D16AP / A15 T8110. The analysed image is `t8110si / iBoot-6338.0.0.200.19`, 1 MiB.

## Binary source and identity

The raw image is publicly available in the `it4sec/apple_roms` repository:

- File: `resources/APROM/SecureROM for t8110si, iBoot-6338.0.0.200.19`
- Size: `1,048,576` bytes
- Git blob SHA-1: `abe4aef920e7354e4ff9333713f2d7a6753670e5`
- Repository: https://github.com/it4sec/apple_roms

The blob SHA-1 is a Git object identifier, not a substitute for the SHA-256 that USBeyond computes on the local image. Public device references associate the iPhone 13 mini with T8110 BootROM 6338.0.0.200.19. The third-party vulnerability notes use the same ROM build but describe an iPhone 14 board; device-specific fuse/configuration assumptions still require separate evidence.

## Disassembly findings

I independently decoded the following functions from the raw image.

### 1. The fixed address is a control block, not the 0x800-byte endpoint buffer

At `0x100014054` (`dfu_endpoint_setup`):

- It reads the endpoint-init flag at control-block offset `0xD81`.
- If that flag is set, it returns without doing endpoint setup.
- Otherwise it calls the allocator with `w1 = 0x800`.
- It stores the returned allocation pointer at control-block offset `0xDA8`.

Therefore `0x1FC022000` is the base of a DFU control structure. It is not itself the base address of the separately allocated 0x800-byte endpoint buffer.

### 2. The destination pointer is a separate control-block field

At `0x100013FD0` (`dfu_recv_setup`):

- The function stores its incoming `x0` pointer at `0x1FC022DA0`.
- It stores `w1` as the transfer limit at `0x1FC022D84`.
- It waits on the state byte at `0x1FC022D80`.

At `0x100014360`, the data-copy block:
- loads the destination pointer from `0x1FC022DA0`;
- adds the current `bytes_received` offset;
- calls the range validator at `0x10000AB5C`;
- loads the endpoint/source buffer pointer from `0x1FC022DA8`;
- passes the incoming length to the copy routine at `0x100016E90`.

### 3. The callback checks the transfer bound before the copy

At `0x10001412C`, the DNLOAD control handler reads `wLength` and rejects values at or above `0x801`. It stores the accepted length at `0x1FC022D90`.

At `0x1000142E4`:

- It compares the incoming length with the stored `wLength` at `0x1FC022D90`.
- It loads `bytes_received` from `0x1FC022D8C`.
- It calculates `bytes_received + incoming_length`.
- It compares that sum against the transfer limit at `0x1FC022D84`.
- The in-range branch continues to the copy block at `0x100014360`.

The range validator at `0x10000AB5C` checks bit 0 of the byte at `0x1FC0218E6`. If set, it returns success without checking the configured lower/upper bounds. The companion setter at `0x10000AA90` also returns early when this bit is set. This is a potentially important configuration-dependent bypass.

A targeted scan found reads of this byte but no direct byte store that initializes it; writes to the containing word at `0x1FC0218E4` modify other flag bits. Its runtime value on the retail D16AP iPhone 13 mini is therefore **unknown**. CPFM `0x03` is the normal production fuse value; that fact alone does not prove that this separate SRAM flag is set. The public notes' assertion that it is always set needs a real device read or independent evidence.

Even if the range-bypass bit is set, that does not prove an arbitrary destination is writable or that immutable SecureROM code can be modified. The currently identified DFU caller supplies a fixed staging-buffer base, as described below.

### 4. A separate check/use race is visible in the copy path

The instructions at `0x100014360` expose a more interesting candidate than the claimed linear buffer overflow:

1. `0x100014364`: load the destination pointer from `0xDA0`.
2. `0x100014368`: add the current `bytes_received` offset.
3. `0x100014374`: call the SRAM range validator with that computed address and the incoming length.
4. `0x100014384`: reload the destination pointer from `0xDA0`.
5. `0x100014388`: reload `bytes_received`.
6. `0x100014398`: call `memcpy` using the newly loaded pointer and offset.

The address and offset used for the copy are therefore not the same register values that were checked. If another execution context can change `0xDA0` or `0xD8C` between the validator returning and the later loads, the copy may use a different destination or offset from the one validated.

**This is a genuine code-level check/use discrepancy, but not yet a demonstrated exploit.**

A plausible interleaving event is visible in the GETSTATUS path of `0x10001412C`:

- It checks that the DFU state at `0xD82` is 7.
- It reads `bytes_received` at `0xD8C` and requires it to exceed `0xF`.
- It subtracts `0x10`, clears the previous 16-byte tail at the destination, and resets `bytes_received` to zero at `0x100014268`.

The data-copy path later reloads `bytes_received` at `0x100014388`. If GETSTATUS can run between the range check and this reload, the copy destination shifts backwards by the old offset even though the validator checked the forward-shifted address.

The offline model can demonstrate the logical mismatch:

```powershell
py -m usbeyond dfu-race-model --interleave-getstatus
```

The default model now uses the observed destination base `0x1FC050000` and a representative staging envelope capped at `0x370000`. With GETSTATUS interleaved, the destination changes back to the beginning of that staging region but remains inside the modelled envelope. A separate unit test uses a deliberately out-of-range base to show the condition that would be required for a genuine range escape. The exact runtime validator bounds and whether the interleaving is schedulable remain unproven.

The missing proof is whether a host-controlled GETSTATUS setup can run concurrently or re-enter the relevant callback during the narrow check/use window. We also need to establish the actual pointer values supplied to `dfu_recv_setup`, and whether the USB controller/interrupt path permits this interleaving. If callbacks are serialized, this candidate may not be exploitable.

This candidate should be investigated before discarding the T8110 DFU path. It is distinct from the unsupported claim that resetting `bytes_received` alone creates a 0x5A8-byte overflow.

### 5. The 0x570 / 0x580 / 0xD81 fields are control-flow gates, not buffer contents

The static control structure contains:
- `0x570`: reinitialisation flag;
- `0x580`: pool pointer;
- `0xD81`: endpoint-init flag;
- `0xDA0`: destination pointer;
- `0xDA8`: endpoint buffer pointer.

The actual 0x800-byte endpoint buffer is allocated separately. These fields are not offsets into that allocated buffer. The public notes describe the control-block base as the download-buffer base, which is the key memory-layout error.

A targeted instruction-pattern scan of the full 1 MiB ROM found one direct store to the `0xDA0` pointer field: `0x100013FF0`, which stores incoming `x0` from `dfu_recv_setup`. Two direct reads were found: `0x100014250` in the control-request path and `0x100014364` in the data-copy path.

The sole direct `BL` call site found for `dfu_recv_setup` is `0x100002140`. Its caller sets:
- `x0 = 0x1FC050000` (fixed destination/staging base);
- `x1 = x22` (the computed staging capacity);
- `w2 = 1`.

The value in `x22` comes from `0x100008160`, which derives available capacity from the memory-boundary register at `0x1FC020188` and caps it at `0x370000`. This strongly suggests that the destination pointer is a fixed staging-buffer base, not a host-selected arbitrary address. The direct-call scan is not a complete proof against indirect callers, but it materially weakens the arbitrary-pointer-overwrite theory.

For the currently identified caller, the GETSTATUS reset changes the copy destination back to `0x1FC050000`, the start of that staging region. The model therefore reports a check/use mismatch but still places the copy within the representative staging envelope. That is a data-integrity race candidate, not a demonstrated protected-memory write.

The reinitialisation paths decode as follows:

- `0x10000C440`: if the byte at control-block offset `0x570` is already set, it skips the USB/endpoint reinitialisation path. Otherwise it performs setup and sets the flag.
- `0x10000C4B4`: checks the pool pointer at offset `0x580`; if absent, it calls `0x10000C2B8` to initialise the pool. It then selects a handler and calls it using `BLRAAZ` after pointer authentication.
- `0x10000C54C`: if the `0x570` flag is set, it enters teardown and clears that flag.
- `0x100014054`: the `0xD81` flag makes endpoint setup return early.

These are real state-machine gates, but their existence does not show that a transfer-buffer overflow can modify them. The published chain still needs a demonstrated write into the control structure. The event-loop dispatch also is not a plain unauthenticated indirect branch: the selected handler pointer is authenticated before the call.

### 6. USBurst's DWC3 premise is unsupported for this target

The iPhone 13 mini uses a Lightning connector with USB 2.0 signalling. Apple's Lightning-to-USB cable specification identifies it as a USB 2 cable. The public Apple Silicon DWC3 binding describes DWC3 controllers for Type-C ports and lists T8103, T8112, T6000, and T6020 compatibles; it does not list T8110 as a DWC3 controller compatible.

This does not mathematically prove that no DWC3 IP exists anywhere in the T8110 SoC, but it means USBurst's A15 DWC3 debug-FIFO/MMIO assumptions have no public hardware evidence. Until the actual T8110 USB controller identity, register map, and firmware are established, the DWC3 patch path should be treated as unsupported. The repository's vendor memory-read/write requests are also not shown to exist in Apple's DFU protocol.

References:
- Apple Lightning-to-USB cable specifications: https://www.apple.com/uk/shop/product/muqw3zm/a/lightning-to-usb-cable-1m
- Apple Silicon DWC3 binding discussion: https://lore-kernel.gnuweeb.org/asahi/20250906-atcphy-6-17-v2-6-52c348623ef6%40kernel.org/T/

### 7. SET_DESCRIPTOR is routed to the unsupported-request path

The USB standard-request dispatcher begins at `0x100013470`. It reads the `bRequest` field, subtracts one, and indexes the relative jump table at `0x100013BDC`.

For `SET_DESCRIPTOR`, `bRequest = 7`, so the table index is 6. Entry 6 resolves to `0x100013B74`, the unsupported-request/error handler (which calls the USB error/status routine at `0x100012D98` before returning). The USBurst C PoC sends request 7, so its claimed descriptor-overflow path is not supported by this dispatcher.

The descriptor-construction routine at `0x1000130F4` builds descriptor output from internal tables registered in the DFU/USB context. Its copy lengths are derived from those internal entries; this is not evidence of a host-supplied descriptor being copied into a fixed 256-byte parser buffer.

This finding is scoped to the standard-request dispatcher examined in this SecureROM build. It does not rule out a separate parser reachable through another request class, but USBurst's specific `SET_DESCRIPTOR` route is contradicted by the dispatch table.

## Consequence for the published exploit claim

The public notes describe `0x1FC022000` as the 0x800-byte download buffer and treat `0x1FC022DA0`, `0x570`, and `0x580` as fields reachable by overflowing that buffer. The disassembly shows that interpretation is wrong: `0x1FC022000` is the control-block base; the endpoint buffer is separately allocated and its pointer is stored at `0xDA8`.

The TOCTOU theory also needs more than a counter reset. If `bytes_received` becomes zero, the checked expression becomes `0 + incoming_length`. The callback still compares the incoming length against the stored `0x800` limit before the copy. Resetting the offset can cause data to be copied at the beginning of the destination again; it does not by itself establish a copy longer than the allocation or a write into the control block.

**Current assessment:** the published TOCTOU-to-control-block-overwrite chain is not supported by the actual control flow examined so far. This is not proof that the SecureROM has no vulnerability. A different corruption path, DMA overrun, stale pointer, or length inconsistency would need to be demonstrated from the relevant instructions before the exploit theory can be revived.

The proposed patch target `0x100024730` is in the SecureROM image and begins with a PAC-protected function prologue. A software SRAM range-check bypass is not evidence that the read-only ROM mapping accepts writes. That write-permission assumption remains unproven.

## Tool added to USBeyond

Run:

```powershell
py -m usbeyond rom-audit path\to\t8110_secure_rom.bin --json reports\a15-rom-audit.json
```

To include a Ghidra listing export:

```powershell
py -m usbeyond rom-audit path\to\t8110_secure_rom.bin --listing-csv path\to\listing.csv --json reports\a15-rom-audit.json
```

The auditor:
- hashes the local ROM and checks its expected size;
- maps relevant function addresses to ROM offsets and records their bytes;
- optionally matches anchor addresses against a Ghidra CSV listing;
- scans AArch64 direct `BL` call sites, inventories `memcpy` callers, and finds unsigned-immediate `LDR/STR` references for the DFU pointer fields;
- emits the corrected control-block/buffer interpretation and the current claim assessment.

The reference scan is syntactic, not a full disassembler: it can miss indirect calls, computed addresses, pair operations, and aliases. It is intended to narrow Ghidra review, not replace it.

The separate `dfu-race-model` command models the possible GETSTATUS interleaving and reports whether the address used for copying differs from the address validated earlier. Both tools are offline-only. They do not send USB requests, alter a device, or execute payloads.

## Preliminary triage of additional copy paths

The direct-call scan identifies 89 calls to the ROM's `memcpy` implementation, including 18 in the USB-related address range and 5 in the IMG4-related range. These are triage targets, not vulnerability findings.

| Address | Path inspected | Preliminary result |
|---|---|---|
| `0x1000130F4` | USB descriptor construction | Builds output from internal descriptor tables; not a host-supplied descriptor overflow. |
| `0x1000148A0` | USB transfer routine | Performs length/capacity checks and checked pointer arithmetic before segmented copies. |
| `0x100014AE8` | USB transfer routine | Performs transfer-size and buffer checks before copy operations. |
| `0x100006CF0` | IMG4 buffer handling | Uses checked additions and range comparisons before the copy. |
| `0x100006DF0` | IMG4 tag handling | Short fields are bounded; longer fields are passed through a length-validation helper before copying. |
| `0x100006F28` | IMG4 field copy | Copy length is validated through the preceding parser path. |

These are preliminary source-level observations, not a proof that the routines are free of bugs. The next step is to audit the helper contracts and all callers, not to assume a copy is safe merely because one caller has checks.

The next static review is now focused on:
1. The IMG4 parsing/copy paths around `0x100006324`, `0x100006B6C`, `0x100006CF0`, and `0x100006F28`, with attention to attacker-controlled lengths and pointer arithmetic.
2. The generic USB transfer routines around `0x1000148A0` and `0x100014AE8`, especially the buffer-capacity and segment-length calculations preceding their copy calls.
3. The execution context of the DFU control and data callbacks, to determine whether GETSTATUS can actually interleave with the copy routine.
4. Any indirect caller or alias that could change `0xDA0`; the direct call site found so far supplies the fixed staging base.

The runtime value of the range-bypass flag on D16AP also remains unknown. When the iPhone is next connected in DFU, the new read-only query can capture the public identity fields:

```powershell
py -m usbeyond dfu-info --json reports\d16ap-dfu-info.json
```

It invokes only `irecovery -q`, reports CPID/CPRV/CPFM/BDID and related non-unique fields, and redacts ECID/serial identifiers. This can confirm the target's reported CPFM but cannot directly read `0x1FC0218E6`.

Keep all tests offline/read-only until a concrete memory-safety violation is established.
