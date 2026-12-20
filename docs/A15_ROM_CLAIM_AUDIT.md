# A15 SecureROM claim audit

Target: iPhone14,4 / D16AP / A15 T8110. The analysed image is `t8110si / iBoot-6338.0.0.200.19`, 1 MiB.

## Binary source and identity

The raw image is publicly available in the `it4sec/apple_roms` repository:

- File: `resources/APROM/SecureROM for t8110si, iBoot-6338.0.0.200.19`
- Size: `1,048,576` bytes
- Git blob SHA-1: `abe4aef920e7354e4ff9333713f2d7a6753670e5`
- Repository: https://github.com/it4sec/apple_roms

The blob SHA-1 is a Git object identifier, not a substitute for the SHA-256 that USBeyond computes on the local image. The iPhone 13 mini is listed among T8110 devices using BootROM 6338.0.0.200.19; the third-party vulnerability notes use the same ROM build but describe an iPhone 14 board. Device-specific fuse/configuration assumptions still require separate evidence.

## Disassembly findings

I independently decoded the following functions from the raw image:

### 1. The fixed address is a control block, not the 0x800-byte endpoint buffer

At `0x100014054` (`dfu_endpoint_setup`):

- It reads the init flag at control-block offset `0xD81`.
- It calls the allocator with `w1 = 0x800`.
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

At `0x1000142E4`:

- It compares the incoming length with the stored `wLength` at `0x1FC022D90`.
- It loads `bytes_received` from `0x1FC022D8C`.
- It calculates `bytes_received + incoming_length`.
- It compares that sum against the transfer limit at `0x1FC022D84`.
- The in-range branch continues to the copy block at `0x100014360`.

The range validator at `0x10000AB5C` checks the range flag at `0x1FC0218E6`. A set bit bypasses that software range check, but this alone does not prove that an arbitrary destination is writable or that immutable SecureROM code can be modified.

## Consequence for the published exploit claim

The public notes describe `0x1FC022000` as the 0x800-byte download buffer and treat `0x1FC022DA0` as an overflow-reachable pointer inside/after it. The disassembly shows that interpretation is wrong: the former is the control-block base; the latter is a pointer field in that control block; the actual endpoint buffer is separately allocated and referenced through the field at `0xDA8`.

The TOCTOU theory also needs more than a counter reset. If `bytes_received` becomes zero, the checked expression becomes `0 + incoming_length`. The callback still compares the incoming length against the stored `0x800` limit before the copy. Resetting the offset can cause data to be copied at the beginning of the destination again; it does not by itself establish a copy longer than the allocation or a write into the control block.

**Current assessment:** the published TOCTOU-to-arbitrary-pointer-overwrite chain is not supported by the actual control flow examined so far. This is not proof that the SecureROM has no vulnerability. A different corruption path, DMA overrun, stale pointer, or length inconsistency would need to be demonstrated from the relevant instructions before the exploit theory can be revived.

The proposed patch target `0x100024730` is in the SecureROM image and begins with a PAC-protected function prologue. A software SRAM range-check bypass is not evidence that the read-only ROM mapping accepts writes. That write-permission assumption remains unproven.

## Tool added to USBeyond

Run:

```powershell
py -m usbeyond rom-audit path\to\t8110_secure_rom.bin --listing-csv path\to\ghidra-listing.csv --json reports\a15-rom-audit.json
```

The auditor:
- hashes the local ROM and checks its expected size;
- maps relevant function addresses to ROM offsets and records their bytes;
- optionally matches anchor addresses against a Ghidra CSV listing;
- emits the corrected control-block/buffer interpretation and the current claim assessment.

It is offline-only. It does not send USB requests, alter a device, or execute payloads.

## Next disassembly targets

The remaining work is to inspect the full caller chain around `0x10001412C`, the event-loop/reinitialisation paths at `0x10000C440` and `0x10000C4B4`, and every writer of the `0xDA0` pointer field. The specific question is whether any reachable path can corrupt that control-block pointer while preserving the valid DFU state. No device-side test should be attempted until that is established statically.
