# Research scope and safety boundaries

## Initial target

The first supported research profile is the iPhone 13 mini (iPhone14,4), using Apple A15 / T8110, CPID 0x8110, board configuration D16AP.

This is a target profile, not a claim that the device is currently exploitable or that every USB mode is supported.

## Evidence levels

Keep findings separated into:

1. **Observed** — reproduced locally and accompanied by logs or source references.
2. **Documented** — supported by public technical documentation or source code.
3. **Claimed** — asserted by a third party but not independently reproduced.
4. **Hypothesis** — a proposed explanation or research direction.

Do not promote a claim or hypothesis to a demonstrated capability without reproducible evidence.

## Current demonstrated capability

- Enumerate devices already exposed by Windows PnP or Linux `lsusb`.
- Extract visible VID/PID values where the host provides them.
- Filter likely Apple, iPhone, DFU, and Recovery entries.
- Save a local JSON inventory.

## Not implemented

- Raw USB transactions or crafted requests.
- BootROM exploitation or code execution.
- Boot-chain patching, secure-boot bypass, or persistent modifications.
- Firmware restore, downgrade, signing, ticket, or SEP/baseband operations.
- Automatic identification of a specific iPhone from a generic device label.

## Safety rule

Keep the default scanner read-only. Any future low-level transport work must be separately reviewed, documented, opt-in, and tested against a clearly defined safe target. Never imply that USB enumeration alone establishes a vulnerability.
