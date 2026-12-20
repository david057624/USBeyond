# A15 IMG4 copy-path triage

Target image: T8110 SecureROM, `t8110si / iBoot-6338.0.0.200.19`
Load base: `0x100000000`
Image size: `0x100000`
Source blob: `it4sec/apple_roms`, Git blob `abe4aef920e7354e4ff9333713f2d7a6753670e5`

## Independently confirmed direct-call inventory

A raw-image AArch64 `BL` scan finds five direct calls to the ROM `memcpy` implementation at `0x100016E90` inside the current IMG4 triage window `0x100006000..0x100008000`:

| Call site | Direct target |
|---|---|
| `0x1000064E4` | `0x100016E90` |
| `0x100006B6C` | `0x100016E90` |
| `0x100006CF0` | `0x100016E90` |
| `0x100006F28` | `0x100016E90` |
| `0x100007890` | `0x100016E90` |

These are call-site addresses, not function-entry addresses. In particular, the existing audit's labels at `0x100006B6C`, `0x100006CF0`, and `0x100006F28` should be read as copy sites inside larger routines, not as independent IMG4 helper function starts.

Additional direct-call relationships confirmed from the same image:

- `0x10000C98C` calls `0x100006324`.
- `0x1000064FC` calls `0x100006DF0`.
- The direct-call scan finds no direct `BL` caller for `0x100006B6C`, `0x100006CF0`, or `0x100006F28` because those addresses are themselves instructions that call `memcpy`.

## What this establishes

- The five copy sites are real direct `BL` instructions in the identified public T8110 ROM image.
- The call-site inventory is reproducible from the raw image and is consistent with the existing auditor's count of five calls in this address window.
- The function/call-site distinction matters when importing these addresses into Ghidra or building a call graph.

## What this does not establish

- It does not prove that all five call sites are reachable from host-controlled IMG4 input.
- It does not prove a length, pointer, or integer-overflow vulnerability.
- It does not establish that the current ROM image has identical runtime configuration on every D16AP device.
- A direct `BL` scan does not find indirect calls, tail calls, or calls through function pointers.

## Next static-review requirements

For each call site, inspect the containing function in Ghidra and record:

1. The origin of `x0` (destination), `x1` (source), and `x2` (length) at the `memcpy` call.
2. Every definition of those registers on all paths reaching the call.
3. Whether the length is host-controlled, derived from a parsed ASN.1/DER length, or fixed.
4. Whether arithmetic is checked for overflow before pointer addition or subtraction.
5. Whether the destination capacity is established on every path, including error and retry paths.
6. Whether parser state or buffer ownership can change between validation and copy.

Do not mark a path safe solely because one caller has a preceding comparison. The helper's contract and all control-flow paths into the copy must be reviewed.
