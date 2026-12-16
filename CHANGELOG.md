# Changelog

## [0.11.2] - 2026-12-16

### Changed

- Requires `mint >= 1.12.1 and < 2.0.0` (was `>= 1.12.0`). Mint 1.12.0
  raised a `MatchError` on every HTTPS connection that used the default trust
  store when the operating system's store held a certificate OTP cannot decode
  as a plain certificate, as the macOS System keychain can; 1.12.1 leaves such
  certificates out of the trust anchors.

## [0.11.1] - 2026-12-14

### Security

- Requires `mint >= 1.12.0 and < 2.0.0` (was `>= 1.10.2`). Mint 1.12.0 fixes
  EEF-CVE-2026-144982, where a trust store holding a server's own end-entity
  certificate let the holder of that certificate's key pass for any hostname,
  and five client resource-exhaustion advisories (EEF-CVE-2026-134902, -140329,
  -142018, -143856, -144881).

### Behavior change

- Check the trust store in Req's `:connect_options`
  before upgrading. If it contains only a server certificate signed by a
  separate CA, Mint 1.12.0 rejects the connection with `unknown_ca`. Trust
  the issuing CA instead. The default OS trust store needs no change.

## [0.11.0] - 2026-12-10

### Behavior change

- Requires Req 0.7.0 or later (was 0.6.1). Before 0.7.0, Req kept the request
  body when a 301, 302 or 303 redirect changed POST to GET, so a token-endpoint
  form (refresh token, client secret) could reach a cross-origin redirect
  target; 0.7.0 clears the body and strips userinfo from redirect targets.
  Upgrade Req before upgrading req_dpop.
- Refuse `https` to `http` redirects and cross-origin `307`/`308` redirects
  with a request body for DPoP-signed requests in a response step running
  before Req's `redirect` step. Before: when Req followed redirects for a
  signed request, an `https` to `http` redirect or a `307`/`308` redirect
  (RFC 9110 sections 15.4.8 and 15.4.9) to a different origin (scheme, host,
  or port) stripped the `Authorization` and `DPoP` headers on untrusted hops
  but still sent the follow-up request and replayed the original request body
  (such as a token-endpoint form carrying a refresh token or client secret) to
  the redirect target. After: for any request carrying a `DPoP` header while
  Req redirect following is enabled, a redirect from `https` to `http` halts
  with `%ReqDPoP.Error{reason: :insecure_redirect}` (returned as `{:error,
  error}` from non-bang calls and raised from bang calls), even when
  `redirect_trusted: true` or `allow_cross_origin_redirect_with_body: true` is
  set; a `307` or `308` redirect to a different origin of a request that has a
  body halts with `%ReqDPoP.Error{reason: :cross_origin_redirect_with_body}`
  unless `allow_cross_origin_redirect_with_body: true` is passed to
  `ReqDPoP.attach/2` (replaying the body without `Authorization` or `DPoP`
  headers) or Req's `redirect_trusted: true` is set (replaying the body with
  fresh credentials and proof over `https`). Same-origin redirects,
  cross-origin `302`/`303` redirects where Req switches to `GET` without a
  body, bodyless cross-origin `307`/`308` redirects, and requests with
  `redirect: false` keep their existing behavior.
- Validate private/public key consistency in `ReqDPoP.Key.load!/1` (and
  therefore `ReqDPoP.attach/2`, `ReqDPoP.proof/1`, and `ReqDPoP.proof!/1`).
  Before: an EC private JWK whose `d` was outside `1 <= d < n` (such as `0`,
  the curve order `n`, or `2^256 - 1`) or did not match its `x`/`y`
  coordinates loaded and produced signatures that failed verification against
  the proof `jwk` header, and an RSA private JWK whose `d` did not match
  `n`/`e` or whose CRT members failed signing loaded without error (either
  producing unverifiable proofs or failing later at signing time). After:
  `ReqDPoP.Key.load!/1` checks that EC private scalars satisfy `1 <= d < n`
  for the curve (FIPS 186-4 / SEC 1) and derive the JWK's `(x, y)` public
  point, and runs a sign-then-verify self-check for RSA keys against their
  public `n` and `e` members using the selected algorithm (RFC 8017 /
  RFC 7518), covering both the full key and the private exponent `d`.
  Inconsistent keys raise `%ReqDPoP.Error{reason: :inconsistent_key}` (or
  return `{:error, %ReqDPoP.Error{reason: :inconsistent_key}}` from
  `ReqDPoP.proof/1`) with a static message that omits key material. Structs
  returned by `ReqDPoP.Key.load!/1` and `ReqDPoP.Key.generate/1` record the
  checked RFC 7638 public-key thumbprint (`checked_thumbprint`) and a SHA-256
  digest of the key material (`checked_key_digest`) so repeated loads and
  proof calls with an already-checked struct skip the consistency check while
  both match the current `jwk`; hand-built structs without those fields, raw
  JWK maps, `JOSE.JWK` values, and structs whose `jwk` was replaced are still
  checked. Neither field appears in `inspect/1`, key exports, or the proof
  `jwk` header.
- Wrap `:crypto.sign` and `:public_key.sign` failures during proof signing as
  `ReqDPoP.Error` with reason `:signing_failed` and a static message that
  omits key material and the underlying exception term. Before: signing with
  a key that loaded cleanly but fails inside `:crypto.sign` (such as an RSA
  private JWK with corrupt CRT members `p` = 0 or `q` = 0, or an even
  modulus `n`) raised a bare `ErlangError` from `ReqDPoP.proof/1`,
  `ReqDPoP.proof!/1`, and non-bang `Req` requests such as `Req.get/2`. After:
  `ReqDPoP.proof/1` and non-bang `Req` requests return
  `{:error, %ReqDPoP.Error{reason: :signing_failed}}`, and `ReqDPoP.proof!/1`
  and bang `Req` requests raise `%ReqDPoP.Error{reason: :signing_failed}`.

### Documentation

- Clarify the 0.9.0 release notes for JWK `alg` enforcement (RFC 7517 section
  4.4), which 0.9.0 listed only under `Security` rather than as a behavior
  change. Before (0.8.0): `ReqDPoP.Key.load!/1` ignored the JWK `alg` member;
  an RSA JWK labelled `"alg": "PS256"` loaded as `:rs256` and signed RS256
  proofs (as did `"alg": "PS384"`), and JWKs labelled with an algorithm the
  library does not produce for that key (`RS384`, `RS512`, or `PS512` on RSA;
  anything other than `ES256` on P-256) loaded and signed with the key type's
  default (`RS256` or `ES256`). After (0.9.0 and later): `ReqDPoP.Key.load!/1`
  enforces the JWK `alg` member, so an RSA JWK labelled `"alg": "PS256"` signs
  PS256 proofs (and from 0.10.0, `"alg": "PS384"` signs PS384 proofs rather
  than failing with `:unsupported_key` as in 0.9.0), while JWKs labelled with
  an unsupported or mismatched algorithm for that key (`RS384`, `RS512`, or
  `PS512` on RSA; anything other than `ES256` on P-256; anything other than
  `ES384` on P-384) are refused by `ReqDPoP.Key.load!/1`, `ReqDPoP.attach/2`,
  and `ReqDPoP.proof/1` with `ReqDPoP.Error` reason `:unsupported_key`. Before
  upgrading from 0.8.0, operators with stored JWKs that carry an `alg` member
  should verify that each server's `dpop_signing_alg_values_supported`
  metadata (RFC 9449 section 5.1) includes the algorithm named in the stored
  JWK and that no stored JWK names an unsupported algorithm for its key type.

### Security

- Raise the documented Erlang/OTP runtime floor in `SECURITY.md` and the
  release workflow pins to OTP 27.3.4.21, 28.5.0.10, and 29.2 or later for the
  December 2026 security fixes (CVE-2026-129343, CVE-2026-130425,
  CVE-2026-123639, CVE-2026-128875, and CVE-2026-133565). No library code
  changed.

## [0.10.0] - 2026-12-05

Added:

- Add ES384 DPoP proofs with exact-width P-384 private JWK validation.
- Add PS384 DPoP proofs with generated RSA-3072 keys, a durable `"alg":
  "PS384"` JWK label, and explicit SHA-384 MGF1 and 48-byte salt parameters.
  Unlabeled RSA keys retain the RS256 default but may select PS384 explicitly.

Changed:

- Update deployment guidance to prefer a stronger negotiated classical option
  when both DPoP peers advertise it: ES384 with a newly generated P-384 key,
  or PS256/PS384 with a newly generated RSA-3072 key. Retain ES256 for
  interoperability and identify every supported option as classical rather
  than post-quantum protection.

Security:

- Enforce curve-specific ECDSA algorithm matching and keep ES384/PS384
  opt-in through the same RFC 9449 server-advertisement requirements as the
  existing nondefault algorithms. Existing defaults and stored keys are not
  migrated automatically.

## [0.9.1] - 2026-12-05

Fixes:

- Restore algorithm inference for a directly constructed
  `%ReqDPoP.Key{jwk: jwk, alg: nil}`. Version 0.9.0 accidentally passed `nil`
  through the declared-algorithm mismatch check and rejected this input. The
  restored path still enforces a JWK's declared `alg`; a non-nil struct
  algorithm cannot override it, and a caller option cannot override a
  nondefault algorithm explicitly selected by a hand-built struct. The
  inferred RS256 default in `generate(:rs256)` and
  `load!(unlabeled_rsa_jwk)` remains selectable with `alg: :ps256`, as it was
  in 0.9.0.

Changed:

- Document that PS256 persistence depends on retaining the JWK `"alg"` member,
  that unlabeled RSA keys default to RS256, and how to select either algorithm
  without bypassing declared-algorithm enforcement.
- Declare `:public_key` as a directly used OTP application. PS256 signing calls
  its RSA-PSS implementation directly instead of relying on JOSE to start it
  transitively.
- Harden the trusted-publishing workflow so verification and staging both use
  the immutable triggering commit, require that commit to be reachable from
  `main`, check the lockfile, and treat documentation warnings as failures.
- Pin the Python Auth0, Authlib, and cryptography verifier versions used by CI,
  including the independent PS256 verification path.

## [0.9.0] - 2026-12-03

Added:

- Add PS256 (RSA-PSS with SHA-256) proof signing. `ReqDPoP.Key.generate(:ps256)`
  creates an RSA-3072 key and records `"alg": "PS256"` so an export/load
  round trip retains the algorithm. Proofs use the RFC 7518-mandated 32-byte
  salt and SHA-256 MGF1 parameters. PS256 is recommended for new RSA keys.
- Allow callers to select PS256 or RS256 for an unlabeled compatible RSA key.
  Unlabeled RSA keys still default to RS256, and `generate(:rs256)` remains
  RSA-2048, preserving existing behavior.

Security:

- Enforce a JWK's `alg` member when loading and selecting a signing algorithm.
  P-256 keys accept only ES256; RSA keys accept PS256 or RS256; and a caller
  cannot override a declared algorithm with another one.

## [0.8.0] - 2026-11-15

Breaking:

- `ReqDPoP.Key.load!/1`, and so `ReqDPoP.attach/2` and `ReqDPoP.proof/1`,
  refuse a JWK whose own `use` or `key_ops` member does not allow signing
  (RFC 7517 sections 4.2 and 4.3): `use` must be `"sig"` and `key_ops` must be
  a list of strings containing `"sign"`. They raise `ReqDPoP.Error` with reason
  `:invalid_key`. A key with neither member loads as before. Until now a key
  marked `"use": "enc"` or `"key_ops": ["verify"]` signed proofs.
- `ReqDPoP.Key.public_jwk/1` leaves `key_ops` out of the map it returns. The
  member described the private key, so a signing key's public half came back
  marked `"key_ops": ["sign"]`, which a verifier that checks the member
  refuses.

## [0.7.1] - 2026-11-14

Fixes:

- Return `{request, %ReqDPoP.Error{}}` when rescuing any `ReqDPoP.Error` raised
  during the Req request step (including `htu` construction on redirects such as
  a non-UTF-8 `Location`, `:auth` option conflicts, invalid options, and callback
  type errors), so `Req.get/2` returns `{:error, %ReqDPoP.Error{}}` instead of
  raising while `Req.get!/2` continues to raise; `ReqDPoP.Error` raised in the
  response step (for example on an invalid nonce retry) still raises.

## [0.7.0] - 2026-11-11

Added:

- `ReqDPoP.attach/2` accepts `:origin` and `:htu` to sign a target URI other
  than the URL the request is sent to. RFC 9449 section 4.2 defines `htu` as
  the request's target URI, which differs from the connection URL when a
  client reaches a server at an internal address and sends the public
  authority in `Host`. Until now the only way to sign the public URI was
  `ReqDPoP.proof!/1`, which gives up the plugin's nonce retry.
  `:origin` replaces scheme, host and port and keeps the request path. `:htu`
  is a one-argument function of the request that returns the `htu`; a fixed
  string raises `ReqDPoP.Error` with reason `{:invalid_option, :htu}`, because
  it would be signed into every request. Setting both raises with reason
  `{:conflicting_option, :origin}`. The override applies to the origin of the
  first hop, nonce retries included. A redirect hop to another origin signs
  its own URL.

## [0.6.2] - 2026-11-09

Fixes:

- A redirect whose `Location` header is not valid UTF-8 made the plugin raise
  a bare `ErlangError` from JOSE's JSON encoder while signing the next hop's
  proof, and `ReqDPoP.proof/1` raised the same error for such an `htu` instead
  of returning an error tuple. `htu` must now be valid UTF-8: the plugin raises
  `ReqDPoP.Error` with reason `{:invalid_option, :htu}`, as it does for any
  other `htu` it cannot sign, and `proof/1` returns
  `{:error, %ReqDPoP.Error{reason: {:invalid_option, :htu}}}`.

## [0.6.1] - 2026-10-27

Security:

- Raise the JOSE dependency floor to 1.11.13, which fixes CVE-2026-65625
  through CVE-2026-65632. ReqDPoP only signs proofs with the key its caller
  configures, so none of those advisories reaches its own code; the floor
  keeps an application that uses it from resolving an affected JOSE release.

## [0.6.0] - 2026-10-24

Security:

- With Req 0.7 and later, an untrusted cross-origin redirect re-attached
  `Authorization: DPoP <token>` and a fresh proof bound to the redirect target
  after Req had removed the header. Req 0.7 re-runs every request step on a
  redirect, and the plugin read the token back from its own option. The plugin
  now signs per hop and, when Req withholds the token, sends no `DPoP` header
  either. With Req 0.6 the redirect target received the previous hop's proof
  (stale `htu`, reused `jti`) and no token; it now receives neither. Proof-only
  requests follow the same rule: no proof crosses to an untrusted origin.
- `ReqDPoP.Key.load!/1` now requires a complete private signing key: a P-256
  EC key with 32-byte `x`, `y`, and `d`, or an RSA key of at least 2048 bits
  (RFC 7518 section 3.3) with `n`, `e`, and `d`. Before, a partial or
  public-only JWK loaded and then crashed inside JOSE at signing time with the
  decoded private scalar in the stack trace arguments. Hand-built
  `%ReqDPoP.Key{}` structs are re-validated. `inspect/1` of a key shows only
  the algorithm.
- Server nonces are checked against RFC 9449 section 8 syntax (`NQCHAR`,
  at most 1024 bytes, exactly one `DPoP-Nonce` header). Before, a non-UTF-8
  nonce crashed the request with an Erlang JSON error.
- `WWW-Authenticate` parsing reads `error="use_dpop_nonce"` only from the
  `DPoP` challenge's own parameters, not from other schemes or quoted text.
- Nonce challenge bodies are decoded with the caller's own Req options. The
  body is decompressed only when the caller set `compressed: true`, which Req
  documents as opt-in because of decompression bombs, and bodies over 64 KiB
  are not inspected. The section 8 JSON form is recognized only on proof-only
  (token endpoint) requests.
- Server nonces and the nonce retry budget are tracked per origin, and a hop
  that received no proof does not answer a nonce challenge.
- `:max_nonce_retries`, `:retry_on_nonce`, `:access_token`, `:nonce`,
  `:clock`, and `:jti` are validated at `attach/2`. Before,
  `max_nonce_retries: nil` retried without bound.
- Setting Req's `:auth` option together with `:access_token` raises
  `ReqDPoP.Error` instead of silently letting one overwrite the other on
  retried hops.
- The proof `jwk` header carries only the RFC 7638 thumbprint members. Other
  members of a loaded JWK map, such as `kid` or application fields, no longer
  travel in every proof. `ReqDPoP.Key.proof_jwk/1` returns that map.
- A plain-string `:access_token` no longer appears in `inspect/1` output for
  the request, matching Req's redaction of the `Authorization` header.
- `ReqDPoP.Error` for an invalid `:key` no longer embeds the rejected value;
  the reason is `:invalid_key`.
- `mix.exs` declares `{:mint, ">= 1.10.2"}` so consumers resolve past the
  mint releases with open advisories (EEF-CVE-2026-82672, -82728, -82729,
  -91043, -92103, -94194). Development lockfile: mint 1.11.0, finch 0.24.0,
  req 0.7.5.

Fixes:

- Nonce retry recognizes the RFC 9449 section 8 authorization server
  challenge: status `400`, a JSON body of `{"error": "use_dpop_nonce"}`, and a
  `DPoP-Nonce` header, with no `WWW-Authenticate`. Before, only the section 9
  `WWW-Authenticate` form triggered a retry, so token endpoint requests never
  retried against a server that follows the RFC.
- Req's retry and redirect steps get a fresh proof (new `jti`, current `htu`
  and `htm`) instead of a replay of the previous hop's proof. With Req 0.6 the
  plugin queues its step for the re-run, including after transport errors;
  Req 0.7 re-runs every step.
- A streaming (`into:`) challenge response is cancelled before the nonce
  retry, as Req's redirect step does.
- `htu` is the wire form of the target URI: lowercase scheme and host, `/`
  for an empty path, no userinfo, query, or fragment. A relative or non-HTTP
  `htu` raises `ReqDPoP.Error`. Before, `Req.get!(client)` against a bare
  `base_url` signed `https://host` while the request line carried `/`, and
  verifiers that compare paths rejected the proof.
- An empty `:access_token` means proof-only mode: no `Authorization` header and
  no `ath` claim. Before, `ath` was computed over the empty string while the
  header was omitted.
- `:alg` must match the key type. Keys other than P-256 EC and RSA raise
  `ReqDPoP.Error` with reason `:unsupported_key` instead of a raw JOSE error.
- `attach/2` called twice on one request replaces the configuration instead
  of adding a second set of steps.
- CI pins `auth0-api-python`, fails instead of skipping when the Python
  verifier is missing, and runs the suite against Req 0.6 as well as the lock.

## [0.5.3] - 2026-07-17

- Raise the JOSE dependency floor to 1.11.12. This keeps the earlier security,
  package-metadata, and Erlang/OTP 28 EC key fixes while also correctly
  encoding Elixir `nil` as JSON `null` with Erlang/OTP's built-in JSON module.

## [0.5.2] - 2026-07-16

- Raise the Req dependency floor to 0.6.1, the first release patched for
  EEF-CVE-2026-49755 decompression-bomb denial of service.

## [0.5.1] - 2026-05-31

- Correct the README installation snippet now that the package is published on
  Hex.

## [0.5.0] - 2026-05-31

- Initial Req plugin for RFC 9449 DPoP proof generation.
- Adds DPoP proof and optional `Authorization: DPoP ...` headers.
- Computes `ath` for access-token mode.
- Supports proof-only token endpoint requests.
- Retries DPoP nonce challenges with a nonce-bound proof.
- Supports ES256 and RS256 signing keys.
