# A15 downgrade research: requirements and blockers

Target: iPhone 13 mini (iPhone14,4), A15 / T8110, iOS 17.3.1 (21D61).

## Separate problems

1. Firmware availability: an IPSW provides firmware files and metadata.
2. Device compatibility: it must contain a matching BuildIdentity for the exact product, board, and chip.
3. Apple authorization: restore normally requires a valid personalized signing response/ticket for the device and restore session. A local manifest or saved blob is not proof that the requested restore can be authorized.
4. Boot-chain execution: a bootrom/bootloader vulnerability, if one exists and is usable, is separate from restore authorization.
5. SEP and baseband compatibility: these components have independent version/compatibility constraints.
6. Data and recovery: restores erase data; backup and recovery planning matter.

## What the IPSW inspector does

It reads BuildManifest.plist and reports product version, build number, and matching BuildIdentity metadata for iPhone14,4. It performs no network calls and makes no restore attempt.

It deliberately does not claim that Apple is signing a build. Current signing status must be checked against an authoritative live source at the time of a proposed restore. A matching identity does not establish that a valid personalized ticket exists.

## Research priorities

- Preserve exact target identifiers and verified firmware metadata.
- Compare the target IPSW BuildIdentity against product/chip/board identifiers.
- Inventory saved SHSH blobs and identify exactly which build/device/nonce they describe; never assume a blob for another build can authorize 17.3.1.
- Research SEP/baseband compatibility independently.
- Audit public A15 exploit claims against source and reproducible evidence before integrating anything.
- Never run an unreviewed exploit or restore script against the phone.

## Current conclusion

USBeyond cannot currently downgrade this A15 device to iOS 17.3.1. It has no demonstrated A15 bootrom exploit, no restore-signing bypass, and no restore implementation. These additions improve local evidence collection and firmware analysis; they do not remove Apple's signing requirements.
