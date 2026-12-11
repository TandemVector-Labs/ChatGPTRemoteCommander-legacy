# RC012 device-neutral WebAuthn credential -> J01 P-256 cryptographic bridge

Status: **source-only / no live enrollment / no Full Access / no install / no merge without review**.

The owner completed a **separate, temporary localhost phone WebAuthn registration and
authentication check** on Linux Emad Laptop on 2026-12-05; that check returned
registered=true, phase=auth-verified and grantIssued=false.
It was intentionally short-lived, deleted from the host, and is **not** a J01
credential or proof of its device class.

This isolated module demonstrates a verified webauthn.create response with
**ES256 P-256, UP+UV, exact RP ID, HTTPS origin, nonce and 90-second freshness**.
It extracts an SPKI public key compatible with the *existing*
src/gui-j01-webauthn-verifier.mjs, then exercises the exact J01
webauthn.get challenge/signature/replay logic with a synthetic
test-only P-256 key. It uses official @simplewebauthn/server@14.1.0 and
the isolated npm lockfile; it never loads private OS/ChatGPT credentials,
contacts real users, asks for a phone PIN or alters Commander.

## Local verification

    cd qa/rc012-phone-j01-credential
    npm ci --ignore-scripts --no-audit --no-fund
    npm test

The 25 phone/credential QA fixture tests cover positive none-attestation registration and exact J01
signature interoperability; forged challenge, wrong origin, wrong RP hash,
missing UP/UV, unsupported key algorithm, malformed CBOR, mismatched credential
IDs, schema and expiry, plus one-time nonce replay. Tests use *synthetic P-256
keys*, not a real phone credential or an authorized owner grant.

## Minimum-equipment/transport-neutral product path (DECISION, NOT IMPLEMENTATION)

Bluetooth, Tailscale, a mobile phone, and a USB security key must NOT be universal
installation or ordinary-operations prerequisites. The existing Commander
ChatGPT Tunnel is a different transport from Tailscale. The default product
should retain available owner-authorized, unprivileged shell/file/headless
browser work without phone pairing. Normal native install/update can request
only the OS's real UAC/polkit authorization for the exact package effect.

For optional J01 authentication, prefer a supported OS platform credential
(e.g. Windows Hello) on the same host if independent owner enrollment and a
trusted exact-operation display are actually available. A phone browser may
also authenticate on the phone itself over an independently trusted HTTPS RP,
without Tailscale or Bluetooth; that is NOT a cross-device/hybrid Passkey QR
flow, which typically uses Bluetooth proximity. A browser link/QR alone is
never a signed approval. In restricted/offline environments, retain ordinary
functionality and fail closed only for operations lacking an acceptable secure
owner channel. This QA contract proves just the cryptographic distinction:
platform/internal, absent-transport, and hybrid metadata are NOT authority.

No existing Linux X11, Wayland, Windows OS account, polkit prompt or platform
WebAuthn UV response by itself proves that a trusted UI showed the exact J01
privileged action. Do not silently downgrade that security gate.

## Owner-host verified-proof bridge (source-only, NO_GRANT)

The source module src/v012-owner-j01-verification-bridge.mjs provides a
native-host-only proposal/verification adapter over existing
createJ01WebAuthnVerifier and V2GrantRegistry: fresh nonce, native owner/seat
context before/after, exact canonical payload, independent pinned WebAuthn
credential with UP+UV, atomic counter claim and append-only signed public
evidence receipt. It cannot sign an owner approval, enroll a device, grant
a Worker, or relax the real native-owner authorizer.

The module src/v012-j01-atomic-nonce-journal.mjs stores complete signed
public evidence and validates operation/incident/nonce/counter/digest in
one SQLite transaction; v2-access.sqlite remains the ONLY permission DB.
A receipt is forensic evidence, NOT permission. Synthetic ES256 tests
establish only protocol compatibility.

The existing J01 schema covers GUI pointer/keyboard requests only.
It is NOT a system_status tool grant. Actual read-only tool approval
requires its own signed exact-action contract. Before live cutover,
an independently trusted HTTPS owner RP and exact-operation display must
still be enrolled and verified. Plain WebAuthn UV proves credential use,
not protected display of the transaction text. Hardware-protected
Android Protected Confirmation may be an option on supported devices
with separately verified attestation; no hardware capability is inferred.

The bridge is not exposed as MCP or enabled by the existing install:
a qualified OS-owner service must inject the trusted native payload and
context resolvers; the externally protected RP must supply the fresh
signed assertion. All outputs have workerGrantIssued:false.
No caller-supplied test signer or ordinary GUI can claim that authority.
## Native Windows Hello availability preflight (QA only)

`platform-readiness-windows.ps1` uses Microsoft's supported
`WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable` API to check whether
a user-verifying **platform authenticator is available in this Windows
execution context**. It does not show a dialog, create a credential, require
Bluetooth/Tailscale, retrieve owner secrets, or grant anything. Run with
`pwsh -NoProfile -NonInteractive -File platform-readiness-windows.ps1`.
The four-field response is validated by
`classifyPlatformAuthenticatorReadiness()`: all cases hard-deny owner
enrollment, protected operation display, J01 grants, and privileged GUI.

A positive response is only a capability hint; enrollment, OS owner/seat
binding, protected exact-operation review, revocation and native consent
remain separate. A negative response in a background/server session cannot
prove that Windows Hello is unavailable for every interactive user. Linux
does not require the script; the portable classifier maps unsupported and
missing-API cases to safe non-authorizing states. Without an owner-protected
channel, ordinary authorized user-level work remains available; J01
remains fail-closed.

Reference: https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnisuserverifyingplatformauthenticatoravailable

## Synthetic J01 + atomic nonce/epoch integration (QA-only)

`atomic-j01-interop.test.mjs` composes the existing production **verifier**
(`src/gui-j01-webauthn-verifier.mjs`) with the separately developed PR #850
**QA-only** SQLite journal (`qa/rc012-owner-confirmation-contract/atomic-epoch-nonce-store.mjs`).
Six extra tests exercise P-256 ES256 signed exact requests, atomic one-use
nonce consumption, replay denial, pre-commit revocation and policy change,
eight simultaneous same-nonce submissions, missing journal, and mismatched
operation context. The combined 60-case QA suite spans both detached
directories and runs on Windows/Linux with artificial keys and owner IDs.

The SQLite record's `EXTERNAL_PROTECTED_DISPLAY_ATTESTED` string is synthetic
fixture data, **NOT** real display attestation. The fixture accepts the
explicitly hard-coded authenticator count 1 only as a test precondition; it
does **not** implement production atomic WebAuthn credential-counter
management. A fixture result called `J01_WEBAUTHN_OWNER_GRANT_VERIFIED`
does **not** issue an actual owner grant, authorize input, or enroll an owner.
No genuine OS-account/ChatGPT enrollment, protected transaction display,
signed Worker, multi-host ledger or post-revocation effect admission is tested.
Never import this SQLite fixture into production or enable J01 from these
tests. Release remains NoPromote.

## Mandatory independent blockers (NOT implemented here)

1. Human-reviewed initial enrollment with **OS-protected independent authority**
   must authenticate the real owner/host/account and pin a public credential
   outside the compromised same-UID remote agent. Attestation:none cannot
   prove a specific physical phone/hardware or physical user attendance.
2. Run an HTTPS RP on an independently trusted host origin. A WebAuthn passkey
   bound to the short-lived http://localhost test cannot be silently reused.
3. For each J01 operation, show the **exact operation/scope/host/chat** on an
   independently protected owner UI (such as a separately trusted phone HTTPS
   page or a qualified OS-protected exact-operation interface; not ordinary
   Linux X11 or Wayland GUI prompts).
   Require a fresh webauthn.get with UV on the protected trusted origin; its
   challenge must be bound to the canonical J01 operation and approved
   independently. A generic Bluetooth/QR presence flag alone is insufficient.
4. Implement a privileged, authoritative, crash-safe nonce/credential-counter
   journal with atomic revocation/epoch and current owner-seat scope checks;
   integrate with existing J01 + Signed Worker, not a second authority.
5. Owner-attended restore/rollback of native DEB/NSIS on each host and an
   independently qualified security/rights review still gate fleet promotion.

**No production source is modified or imported by default.** Do not interpret
CRYPTO_VERIFIED_NO_OWNER_ENROLLMENT as authorization or deploy the test keys.
The existing Linux X11 and Wayland native-consent fail-closed paths stay intact.

References:
- https://www.w3.org/TR/2026/REC-webauthn-3-20260825/
- https://simplewebauthn.dev/docs/packages/server
- https://developers.google.com/identity/passkeys/use-cases
- https://developers.google.com/identity/passkeys/developer-guides
- https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html
- https://www.w3.org/TR/2026/CRD-secure-payment-confirmation-20261124/