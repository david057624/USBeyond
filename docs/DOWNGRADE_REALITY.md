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

## Reported post-boot kernel read/write capability (Terminus)

A reported kernel read/write (KRW) primitive in an already-running iOS system is not equivalent to control of the pre-boot environment. Its release alone does not demonstrate that the iPhone 13 mini can be booted or restored to an unsigned firmware build from a PC.

| Capability | USBeyond evidence |
| --- | --- |
| Normal host-side USB inventory | Implemented, read-only |
| Local IPSW BuildManifest inspection | Implemented, read-only |
| Terminus KRW on the target device/build | Reported externally; not independently reproduced by USBeyond |
| Pre-boot execution or persistent boot-chain changes | Not demonstrated |
| Apple restore authorization, SEP and baseband compatibility | Separate requirements; not established by KRW |
| A successful PC-only downgrade | Not demonstrated |

No Terminus code is included or executed by USBeyond. This entry records the capability distinction only. The existing application remains read-only, and a device-specific support claim requires reproducible evidence. A reported KRW primitive must not be presented as a working downgrade or restore path.

## Current conclusion

USBeyond cannot currently downgrade this A15 device to iOS 17.3.1. It has no demonstrated A15 BootROM exploit, PC-side low-level USB transport, restore-signing bypass, or restore implementation. The existing tools collect local evidence and inspect firmware metadata; they do not remove Apple's signing requirements.
