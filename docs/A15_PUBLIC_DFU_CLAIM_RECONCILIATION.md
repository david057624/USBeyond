# A15 public DFU claim reconciliation

Target: T8110 / iPhone14,4 (iPhone 13 mini)
ROM build: `t8110si / iBoot-6338.0.0.200.19`
Status: static evidence review; no device exploitability claim.

## Finding

The public `ncxcy/A15-SECUREROM-VULNS` README claims that a DFU counter-reset race creates a 0x5A8-byte overflow from `0x1FC022000` into adjacent control data, and that CPFM:03 makes the range validator unconditionally bypassed.

The first claim is contradicted by the memory-layout interpretation independently recorded in USBeyond's `A15_ROM_CLAIM_AUDIT.md`:

- `0x1FC022000` is the DFU control-structure base, not the 0x800-byte transfer allocation.
- The endpoint staging buffer is separately allocated; its pointer is held in the control structure at offset `0xDA8`.
- Offset `0xDA0` is a pointer field. Its stored value is the copy destination; it is not itself the transfer buffer.
- The identified `dfu_recv_setup` caller supplies a fixed staging destination `0x1FC050000` and a capacity derived from the memory boundary, capped at `0x370000`.
- The DNLOAD path caps an individual transfer at `0x800`, and the callback checks cumulative received bytes plus incoming length against the transfer limit.

Consequently, resetting `bytes_received` to zero can change the copy offset, but does not by itself make a transfer larger than 0x800 bytes or make the destination `0x1FC022000`. The claimed end address `0x1FC022800` is based on treating the control structure as the transfer allocation. That premise is not supported by the decoded allocation and pointer setup.

## CPFM:03 claim: unresolved, not a demonstrated write primitive

The public README says the bypass bit at `0x1FC0218E6` is always set on its CPFM:03 iPhone 14. USBeyond's static review confirms that the validator has a conditional bypass when this bit is set, but does not establish the bit's runtime value on the iPhone 13 mini.

Even if the bit is set, that only removes this validator's range restriction. It does not establish that the caller can choose an arbitrary destination, that ROM pages are writable, or that the transfer length exceeds the actual staging capacity. The identified caller's fixed destination and capacity checks remain relevant.

The public README identifies its tested hardware as iPhone 14 (D27AP), CPID 8110, CPFM 03. It does not provide a device-independent proof that the flag is set on every T8110 board, nor a direct observation from an iPhone 13 mini (D16AP).

## Check/use discrepancy

USBeyond has separately identified a check/use discrepancy in the copy block: the destination and offset are loaded for validation, then reloaded for the later copy. This remains a candidate race only if another execution context can modify the values in that interval. The identified normal caller supplies a fixed staging base, and the GETSTATUS/reset path currently models an offset change that remains within the staging envelope. No protected-memory write is established.

## Current disposition

| Public claim | USBeyond assessment |
|---|---|
| `0x1FC022000` is the 0x800-byte download buffer | Contradicted: it is the control-structure base |
| Resetting the counter alone creates a 0x5A8-byte overflow | Not supported by the actual transfer cap and destination layout |
| CPFM:03 sets the range-bypass flag on the author's D27AP | Reported by author; no independently supplied runtime evidence |
| CPFM:03 necessarily sets the flag on D16AP iPhone 13 mini | Unknown |
| Range-bypass flag alone gives arbitrary ROM writes | Not established |
| DFU check/use discrepancy is exploitable | Unproven; requires concurrency and destination-control evidence |

## Next static questions

1. Trace every caller of the range validator and determine which destinations each caller can supply.
2. Trace the initialization and all writes to the word containing `0x1FC0218E6`; determine whether CPFM is actually read to derive this bit.
3. Resolve the DFU callback execution model: interrupt/task context, serialization, and whether control requests can run during the data-copy critical window.
4. Audit all direct and indirect writers of the `0xDA0` pointer field and all callers of `dfu_recv_setup`.

No exploit, payload, or device modification is included in this note.

## Sources

- Public claim under review: https://github.com/ncxcy/A15-SECUREROM-VULNS/blob/main/README.md
- USBeyond's disassembly-backed layout and caller analysis: `docs/A15_ROM_CLAIM_AUDIT.md`
- USBeyond's copy-site inventory: `docs/A15_IMG4_COPY_TRIAGE.md`
