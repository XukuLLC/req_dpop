# Upgrading from 0.8 to 0.9.x

Version 0.9 began enforcing a JWK's `"alg"` member and added PS256. These
notes apply when upgrading from 0.8 to 0.9.x.
[Keys and signing algorithms](keys_and_algorithms.md) describes the current
rules.

## Declared `"PS256"` begins signing PS256

Before 0.9, a JWK's `"alg"` member was ignored and every RSA key signed RS256.
Starting in 0.9, an RSA JWK carrying `"alg": "PS256"` loads as `:ps256` and
signs PS256 proofs. If you load persisted RSA JWKs with `"alg": "PS256"`,
verify that your authorization and resource servers advertise `"PS256"` in
`dpop_signing_alg_values_supported` and `WWW-Authenticate` `algs` before
upgrading.

## Mismatched or unsupported declared `"alg"` values are rejected

A JWK whose `"alg"` member is unsupported or incompatible with its key type
(for example `"ES384"` on a P-256 key, `"ES256"` on a P-384 key, `"RS256"` on
an EC key, `"ES256"` or `"HS256"` on an RSA key, or a non-string/`nil`
`"alg"`) raises `ReqDPoP.Error` with reason `:unsupported_key` at load time. A
caller `:alg` option or `%ReqDPoP.Key{alg: ...}` struct cannot override a
JWK's declared `"alg"` (`{:alg_mismatch, requested, declared}`).

## Compatibility for unlabeled keys and direct structs

Unlabeled RSA JWKs continue to default to `:rs256` and allow opting into
`alg: :ps256` or `alg: :ps384`. Version 0.9.0 accidentally rejected a directly
constructed `%ReqDPoP.Key{jwk: jwk, alg: nil}`; 0.9.1 restores inference from
the JWK while enforcing any declared JWK `"alg"`. The RS256 default in a key
returned by `generate(:rs256)` or `load!(unlabeled_rsa_jwk)` remains
selectable with either RSA-PSS algorithm. A hand-built struct with a
nondefault algorithm is an explicit selection: it must agree with any declared
JWK algorithm, and a conflicting caller `alg:` option is rejected.

## Preserve or pin an RSA algorithm deliberately

A PS256 or PS384 choice survives an export/load round trip only while the
matching JWK `"alg"` member is retained. Selecting RSA-PSS only through a
hand-built `%ReqDPoP.Key{jwk: unlabeled_jwk, alg: ...}` does not add that
member when `ReqDPoP.Key.export/1` runs. Formats such as PEM do not retain it
either, so the resulting unlabeled RSA key loads as RS256. For durable
persistence, store a JWK whose own `"alg"` is `"PS256"` or `"PS384"`; both
RSA-PSS generators do this. An intentionally unlabeled key must select the
algorithm again after every reload. To keep RS256 when importing a labeled
RSA-PSS JWK, remove or replace its `"alg"` member before loading instead of
trying to override the declaration.
