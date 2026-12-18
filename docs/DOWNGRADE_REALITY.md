# A15 downgrade research: requirements and blockers

Target: iPhone 13 mini (iPhone14,4), A15 / T8110. Initial desired firmware: iOS 17.3.1 (21D61), subject to actual restore feasibility.

## Separate problems

1. **Firmware availability:** an IPSW provides firmware files and metadata.
2. **Device compatibility:** it must contain a matching BuildIdentity for the exact product, board, and chip.
3. **Apple authorization:** ordinary restores require valid Apple authorization/personalization for the device and restore session. A local manifest or a blob for another build is not authorization for the requested build.
4. **USB access:** a PC-only tool must establish whether ordinary PC USB host controllers and drivers can produce the transactions required by the relevant bootrom interface.
5. **Boot-chain execution:** a usable bootrom/bootloader vulnerability, if one exists, is separate from restore authorization.
6. **SEP and baseband compatibility:** these components have independent version and compatibility constraints.
7. **Recovery:** restore attempts can erase data or leave the device requiring recovery.

## What the current IPSW inspector does

It reads BuildManifest.plist and reports product version, build number, and matching BuildIdentity metadata for iPhone14,4. It performs no network calls and makes no restore attempt.

It deliberately does not claim that Apple is signing a build. A matching identity does not establish that a valid personalized ticket exists.

## Research priorities

- Preserve exact target identifiers and verified firmware metadata.
- Compare the target IPSW BuildIdentity against product/chip/board identifiers.
- Inventory saved SHSH blobs and identify exactly which build/device/nonce they describe.
- Research SEP/baseband compatibility independently.
- Audit public A15 exploit claims against source and reproducible evidence.
- Investigate PC-host USB capabilities before designing around a microcontroller-dependent exploit implementation.
- Never run an unreviewed exploit or restore script against the phone.

## Current conclusion

USBeyond cannot currently downgrade this A15 device to iOS 17.3.1. It has no demonstrated A15 BootROM exploit, PC-side low-level USB transport, restore-signing bypass, or restore implementation. The existing tools collect local evidence and inspect firmware metadata; they do not remove Apple's signing requirements.
