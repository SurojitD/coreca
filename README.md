# PKI Control Plane

A production-oriented PKI control plane built incrementally around an
open-source certificate authority backend.

## Current milestone

Phase 1 establishes a reproducible local Smallstep step-ca environment and
verifies certificate issuance, chain validation, renewal, and revocation.

## Security warning

The current CA is for local development only. CA keys and provisioner secrets
must never be committed to source control.
