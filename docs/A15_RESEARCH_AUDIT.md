# A15 research lead audit (18 December 2026)

## Executive result

Two public repositories looked relevant to the iPhone 13 mini (iPhone14,4 / D16AP / A15 T8110 / CPID 0x8110):

- [failbr34k/USBurst](https://github.com/failbr34k/USBurst)
- [ncxcy/A15-SECUREROM-VULNS](https://github.com/ncxcy/A15-SECUREROM-VULNS)

**Neither is currently a safe or reproducible exploit for this project. Do not run either against the phone.** USBurst contains major technical inconsistencies and sends unverified device-write requests. The SecureROM notes are potentially useful reverse-engineering leads, but the repository contains only a README and license, not the ROM image, disassembly project, or the claimed proof-of-concept code.

This is a source-level review only. No code from either repository was executed and no USB traffic was sent to a device.

## 1. USBurst: rejected as an executable exploit

Repository contents at the time of review:
- `dwc3_exploit_chain.py`
- `poc_usb_descriptor.c`
- `extract_key.py`
- `exploit.sh`
- `README.md`

### Critical problems found

1. **The claimed ARM64 shellcode is x86-64.** The C PoC labels its byte array ARM64, but it begins `48 31 C0 48 31 FF 48 31 D2`, which encodes familiar x86-64 register operations, not AArch64 instructions. The Python payload repeats the same architecture mismatch. It cannot execute as described on the A15's ARM64 cores.

2. **The debug-FIFO chain assumes its own unproven primitive.** Before it can patch the DWC3 debug FIFO, it sends vendor-specific requests `0x01` (set address), `0x02` (memory read), and `0x03` (memory write) to the Apple device. The repository does not establish that stock A15 SecureROM implements these requests. The code therefore assumes the memory access mechanism it claims to create.

3. **The descriptor route is not demonstrated.** It sends standard `SET_DESCRIPTOR` requests and assumes they reach a vulnerable parser in the target. There is no A15 trace, ROM disassembly reference, crash signature, or reproducible test result in the repository showing that this request reaches the claimed function in DFU.

4. **The hardware model is asserted, not evidenced.** The README maps DWC3 firmware patch tables and MMIO addresses to A15, but supplies no measured A15 register values, source for the patch words, or validation logs. A host-side USB control transfer does not automatically grant access to the phone's internal DWC3 MMIO address space.

5. **The shell wrapper's CPID argument is not passed to the Python program.** It prints the supplied CPID, but invokes the Python CLI without a CPID argument. This is another sign that the published end-to-end flow has not been checked carefully.

6. **The cited USBLiter8 precedent does not establish A15 support.** Public technical reporting describes USBLiter8 as exploiting a Synopsys DWC2 USB-controller bug on A12/A13, with A14 and later outside that exploit path. USBurst instead claims a different DWC3 descriptor-parser flaw on A15. It supplies no evidence connecting that separate claim to USBLiter8 or validating the alleged A15 DWC3 issue. The README's CVE-2023-39578 reference is not accompanied by a vendor advisory, affected-version mapping, or Apple-specific analysis that substantiates the claimed exploit chain.

### Malware / destructive-behaviour review

The reviewed source files contain no obvious remote downloader, network exfiltration, or shell command that installs persistence. `extract_key.py` reads a local memory-dump file and can write a derived key file. However, **USBurst is not safe to run**: its Python code deliberately sends vendor control transfers intended to write device memory and request execution. A lack of obvious malware does not make an unverified exploit safe.

**Decision:** retain as an untrusted reference for ideas only. Do not install its dependencies or run its exploit scripts on the iPhone.

## 2. A15-SECUREROM-VULNS: useful lead, not yet reproducible

The repository currently contains only `README.md` and `LICENSE`. The README describes a SecureROM build labelled `t8110si, iBoot-6338.0.0.200.19`, with a load base of `0x100000000`, and says the analysis target was an iPhone 14 (D27AP), CPID 0x8110, CPFM:03.

The notes identify interesting areas to independently check in the disassembly:
- DFU control-request handling and state transitions;
- the DNLOAD data callback and its copy-length checks;
- buffer/pool reinitialisation paths;
- range validation and the claimed CPFM-dependent behaviour;
- RSA verification and whether any proposed write primitive can actually reach it.

### Important gaps and target mismatch

- The repository does not include the SecureROM dump, Ghidra/IDA database, function bytes, analysis scripts, or the claimed PoC. The notes cannot yet be reproduced from the repository alone.
- The documented target is D27AP, not this project's D16AP iPhone 13 mini. Sharing CPID 0x8110 does not prove identical board configuration, fuses, ROM build, memory map, or exploitability.
- The proposed path relies heavily on CPFM:03 and a range-check bypass described as enabled on the author's development-fused target. We have no evidence that the user's retail iPhone 13 mini has that fuse configuration. Treat this as a major compatibility blocker, not a transferable assumption.
- The README itself describes some later steps as unresolved or needing testing. Its use of the word "confirmed" is not a substitute for a published, reproducible PoC.

**Decision:** investigate the control-flow claims only after obtaining the exact ROM/disassembly and matching target identifiers. Do not send the suggested overflow, race, or memory-write sequences to the phone.

## 3. What we can safely establish next

1. Capture the iPhone's USB identity in normal mode, Recovery, and DFU using read-only operating-system enumeration. Record VID, PID, interface descriptors where available, and the DFU serial string; redact ECID/serial values in shared reports.
2. Establish the exact device identity: product type iPhone14,4, board D16AP, CPID, BDID, SRTG/BootROM build, and any available fuse/configuration indicators. Do not infer CPFM:03 from CPID.
3. Obtain a trustworthy A15 SecureROM reference for the matching hardware. An IPSW's kernelcache/iBoot components are not the immutable SecureROM; the SecureROM is not simply extracted from the iOS IPSW.
4. Reproduce the public notes offline against the actual disassembly: verify each cited address, instruction, branch condition, buffer size, and call path. Keep a source/ROM hash and annotate every claim as verified, contradicted, or unknown.
5. Only after offline verification, design a non-writing device test. First tests should observe enumeration and protocol responses; no DNLOAD overflow, vendor memory-write, execute, or restore commands.

## 4. Restore reality remains separate

Even a SecureROM code-execution primitive would not by itself make iOS 17.3.1 installable. USBeyond would still need a valid Apple restore authorization path or a separately proven signing/restore bypass, plus compatible SEP/baseband and restore components. A bootrom foothold is not equivalent to a downgrade.

## Sources reviewed

- [USBurst repository](https://github.com/failbr34k/USBurst)
- [USBurst Python implementation](https://github.com/failbr34k/USBurst/blob/main/dwc3_exploit_chain.py)
- [USBurst C descriptor PoC](https://github.com/failbr34k/USBurst/blob/main/poc_usb_descriptor.c)
- [A15 SecureROM notes](https://github.com/ncxcy/A15-SECUREROM-VULNS)
- [Public USBLiter8 technical summary](https://thehackernews.com/2026/06/unpatchable-usbliter8-exploit-breaks.html)
- [Apple Platform Security: A15 security protections](https://support.apple.com/en-gb/guide/security/sec8b776536b/1)

## Audit status

- Source files reviewed: yes
- Unknown code executed: no
- Dependencies installed: no
- Device connected or modified: no
- Exploit verified: no
- Safe next action: read-only device identity and DFU enumeration, followed by offline disassembly validation
