# ADR 0003: MSRV floor raised to 1.96

## Context

`rmcp` 3.x requires `rust-version = "1.88"`. No 1.88 toolchain is installed
for development and verification, and arbitrary historical MSRV toolchains
are not installed without asking.

## Decision

Set the workspace MSRV floor to **1.96**, deliberately, rather than
claiming an unverified 1.88. This is still comfortably above rmcp
3.x's 1.88 requirement, and the CI `msrv` job pins 1.96 accordingly (CI
provisions that toolchain fresh; it does not depend on what happens to be
installed locally).

## Consequence

If a future dependency requires exactly a sub-1.96 floor to be documented
(e.g. for downstream consumers on older toolchains), revisit — 1.88 remains
the technical minimum per rmcp, 1.96 is this project's chosen floor.
