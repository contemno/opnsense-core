# Vendored WebAuthn library — provenance

Source: **contemno/php-WebAuthn** `master` @ `7fb3d7b` — a fork of
[lbuchs/WebAuthn](https://github.com/lbuchs/WebAuthn) `v2.2.0` (`20adb4a`).

Only the `src/` tree is vendored here (as `contrib/webauthn/`); the upstream demo
(`server.php`), tests and docs are not included. Loaded via a small
`spl_autoload_register` in `OPNsense\Auth\WebAuthn`.

## Deviation from upstream lbuchs/WebAuthn v2.2.0

The fork carries security-hardening patches on top of v2.2.0. The vendored `src/`
differs from the pristine v2.2.0 `src/` by exactly these changes (verified by diff):

1. **Origin check anchoring** (`WebAuthn.php` `_checkOrigin`) — the upstream check
   used an unanchored suffix regex (`/rpId$/i`) that also matched sibling domains
   (e.g. `evilexample.com` for rpId `example.com`). Replaced with an exact match or
   dot-boundary registrable-suffix test, plus a guard for a missing origin host.
2. **Object-injection hardening** (`Binary/ByteBuffer.php`) — `unserialize()` /
   `__unserialize()` now pass `['allowed_classes' => false]` and coerce a non-string
   result to empty, so the class cannot be used as a POP gadget.
3. **CBOR depth cap** (`CBOR/CborDecoder.php`) — recursion is bounded (`MAX_DEPTH`)
   to prevent stack-exhaustion DoS from deeply nested attacker CBOR.
4. **Attestation x5c trust-anchor fix** (`Attestation/Format/*`) — attacker-supplied
   x5c chain certificates are now passed to `openssl_x509_checkpurpose` as *untrusted*
   intermediates instead of being appended to the trusted CA list.
5. **FIDO MDS BLOB signature verification** (`WebAuthn.php`
   `queryFidoMetaDataService`) — the metadata BLOB's JWS signature (and, when a root
   is supplied, its x5c chain) is now verified before any attestation roots are
   imported from it.

OPNsense requests attestation `none` and never adds root certificates or queries the
FIDO MDS, so patches 4 and 5 are outside the active code path; they are retained as
defense-in-depth in case attestation is ever enabled. Patches 1–3 harden paths that
are exercised (origin validation, credential deserialization, CBOR parsing of the
attestation object).

License unchanged (MIT, see `LICENSE`).
