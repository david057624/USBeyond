# Research scope and project constraints

## Product direction

USBeyond aims to be a PC-powered, usbliter8-inspired research and downgrade tool. The iPhone connects directly to an ordinary Windows or Linux computer by USB cable. The computer must perform the host-side work.

**External hardware is explicitly out of scope:** no Raspberry Pi, Pico, RP2350, USB development board, or separate microcontroller is required or assumed by the design.

Windows is the first platform. Linux/Fedora follows after the Windows application is reliable.

## Initial target

iPhone 13 mini (iPhone14,4), Apple A15 / T8110, CPID 0x8110, board configuration D16AP.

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
- Inspect local IPSW BuildManifest metadata for iPhone14,4.

## Not implemented

- PC-side raw USB transport or crafted USB requests.
- Direct USB host-controller control.
- BootROM exploitation or code execution.
- Payload loading or boot-chain control.
- Firmware restore, downgrade, signing, ticket, or SEP/baseband operations.
- Automatic identification of a specific iPhone from a generic device label.

## Critical technical question

Some BootROM USB exploits depend on unusually precise or malformed USB transactions. A normal PC USB host controller and operating-system USB stack may not expose the same control that a dedicated microcontroller implementation provides.

USBeyond must investigate whether an ordinary PC can generate the required traffic through available host-controller/driver interfaces. Do not assume that a PC-only implementation is possible merely because normal USB enumeration works.

## Safety and quality rules

- Keep the current scanner read-only.
- Any future low-level transport must be isolated, opt-in, documented, and tested against a clearly defined target.
- Keep chip profiles independent from transport implementations.
- Never imply that USB enumeration alone establishes device identity or vulnerability.
- Clearly label every unimplemented capability.
