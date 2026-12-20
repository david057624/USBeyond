# A15 SecureROM claim audit

Target profile: iPhone14,4 / D16AP / A15 T8110.

## New result: the published overflow arithmetic does not close

The public research describes all of the following:

- DFU download buffer base: `0x1FC022000`
- DFU download buffer size: `0x800`
- maximum accepted DNLOAD length: `0x800`
- `da0` control-field address: `0x1FC022DA0`

If the callback copies from the stated buffer base, the maximum single copy ends at the exclusive address:

`0x1FC022000 + 0x800 = 0x1FC022800`

The alleged `da0` field begins at:

`0x1FC022DA0`

That is `0x5A0` bytes beyond the maximum copy end. Reaching the start of the 8-byte pointer requires a copy length of `0xDA8`, while the stated transfer limit is `0x800`.

Therefore, **the claimed single-callback overflow cannot overwrite `da0` under the same bounds stated in the report**. Resetting `bytes_received` to zero can reset the copy offset, but it cannot increase the accepted transfer length. A different demonstrated primitive, a larger actual callback length, or a different destination/length calculation would be required to reconcile the claim.

This does not prove that the ROM has no vulnerability. It falsifies one key link in the currently published chain as written.

## Tool added

Run:

```powershell
py -m usbeyond.rom_audit path\to\t8110_secure_rom.bin --listing-csv path\to\ghidra-listing.csv --json reports\a15-rom-audit.json
```

The auditor:
- hashes the raw ROM and checks its expected size;
- maps published function addresses to ROM file offsets;
- records the raw bytes at each anchor;
- optionally matches anchor addresses against a Ghidra CSV listing;
- calculates the buffer/transfer arithmetic above.

It is offline-only. It does not send USB requests, alter a device, or execute payloads.

## Evidence needed to reopen the overflow claim

A valid revision must supply the actual disassembly for the callback and prove:
1. the exact destination pointer at the copy site;
2. the exact length passed to the copy;
3. the actual maximum length reaching that copy after all checks;
4. whether DMA or another independent write path can extend beyond the nominal 0x800-byte buffer;
5. how the `da0` field becomes reachable despite the stated transfer limit.

Until those points are evidenced, the TOCTOU-to-`da0`-overwrite link is marked **contradicted by stated bounds**, not a working exploit.
