# Roadmap

## Phase 0 — foundation
- [x] Cross-platform host USB inventory (Windows and Linux).
- [x] Initial A15 / T8110 profile.
- [x] Concise output and JSON report export.
- [x] Basic profile tests.

## Phase 1 — improve device identification
- [ ] Collect verified USB descriptors from the iPhone 13 mini in normal, Recovery, and DFU modes.
- [ ] Record observed VID/PID/interface details with source and device-mode notes.
- [ ] Distinguish the target phone from unrelated devices that happen to contain “DFU” in their name.
- [ ] Add regression fixtures from sanitized reports.

## Phase 2 — research architecture
- [ ] Keep chip profiles independent of transport backends.
- [ ] Document the relevant A15 boot chain and public research.
- [ ] Audit any proposed third-party exploit claims before use.
- [ ] Define explicit evidence and reproducibility requirements.

## Phase 3 — expand carefully
- [ ] Add later SoC profiles only when identifiers are verified.
- [ ] Validate each profile against real hardware and primary sources.
- [ ] Keep unsupported capabilities clearly marked.

Future chip generations are goals, not current support commitments.
