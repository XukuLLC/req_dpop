# Keys and signing algorithms

A DPoP proof is signed with a private key the client holds, and a server binds
the tokens it issues to that key's public half (RFC 9449 section 6).
`ReqDPoP.Key` generates, loads, validates and exports that key.

## Supported algorithms

| `generate/1` argument | Proof `alg` | Key it generates |
| --- | --- | --- |
| `:es256` | ES256, ECDSA with SHA-256 | EC P-256 |
| `:es384` | ES384, ECDSA with SHA-384 | EC P-384 |
| `:ps256` | PS256, RSA-PSS with SHA-256 | RSA 3072 bits, JWK labeled `"alg": "PS256"` |
| `:ps384` | PS384, RSA-PSS with SHA-384 | RSA 3072 bits, JWK labeled `"alg": "PS384"` |
| `:rs256` | RS256, RSASSA-PKCS1-v1_5 with SHA-256 | RSA 2048 bits, no `alg` label |

Any other argument raises `ReqDPoP.Error` with reason
`{:unsupported_alg, alg}`.

RSA-PSS proofs use a salt as long as the hash output and MGF1 with the same
hash (RFC 7518 section 3.5).

## Choosing an algorithm

- Choose an algorithm that both servers advertise: the authorization server
  in `dpop_signing_alg_values_supported` in its metadata (RFC 9449 section
  5.1), and each resource server in the `algs` parameter of its
  `WWW-Authenticate: DPoP` challenge (section 7.1). Not every DPoP server
  accepts ES384, PS256, PS384 or RSA.
- ReqDPoP does not read server metadata, does not infer a preference from a
  challenge, and does not switch an existing key to another algorithm.
- When both peers advertise them, ES384 with a newly generated P-384 key and
  PS256 or PS384 with a newly generated RSA-3072 key are stronger classical
  options. ES384 is the direct elliptic-curve hedge for deployments concerned
  about 256-bit curves; RSA-PSS is an independent classical alternative.
- Keep ES256 when a peer accepts nothing else or the key is already
  registered. `generate(:rs256)` stays at RSA-2048 for compatibility.
- For a new algorithm, generate a new key. Do not relabel an existing one.
- All five algorithms are classical. None provides post-quantum security. The
  [security policy](https://github.com/XukuLLC/req_dpop/blob/main/SECURITY.md)
  holds the deployment guidance.

## Generating and storing a key

A generated key exists only in memory. An application that keeps tokens across
restarts stores the key with them and loads it at startup:

```elixir
key = ReqDPoP.Key.generate(:es256)
jwk = ReqDPoP.Key.export(key)
key = ReqDPoP.Key.load!(jwk)
```

`ReqDPoP.Key.export/1` returns the private JWK as a map. The map contains the
private key, so it is stored as a secret.

The RSA-PSS generators write the algorithm into the JWK, and a reload keeps
it:

```elixir
key = ReqDPoP.Key.generate(:ps256)
jwk = ReqDPoP.Key.export(key) # includes "alg": "PS256"
key = ReqDPoP.Key.load!(jwk) # signs PS256
```

## Loading a key

`ReqDPoP.Key.load!/1` accepts a `ReqDPoP.Key` struct, a `JOSE.JWK` or a JWK
map. The `:key` option of `ReqDPoP.attach/2` and `ReqDPoP.proof/1` accepts the
same three and loads them the same way.

A key loads when all of the following hold:

- It is a complete private key of a supported type: a P-256 EC key with
  32-byte `x`, `y` and `d`; a P-384 EC key with 48-byte `x`, `y` and `d`; or
  an RSA key of at least 2048 bits (RFC 7518 sections 3.3 and 3.5) with `n`,
  `e` and `d`.
- Its `use` member, when present, is `"sig"`, and its `key_ops` member, when
  present, is a list of strings that contains `"sign"` (RFC 7517 sections 4.2
  and 4.3). A key with neither member loads.
- Its `alg` member, when present, agrees with the key type and curve. See
  [Algorithm selection](#algorithm-selection).
- The private key matches the public key. For an EC key, `d` satisfies
  `1 <= d < n` for the curve and derives the public point `(x, y)`. For an RSA
  key, a sign-then-verify check with the selected algorithm against the public
  `n` and `e` passes for both the full key and the private exponent `d`.

Anything else raises `ReqDPoP.Error`:

| Reason | Raised when |
| --- | --- |
| `:invalid_key` | The value is not a key or a valid JWK map, a member is missing or has the wrong width, the key is public-only, or `use` or `key_ops` does not include signing |
| `:unsupported_key` | The key type is not P-256 EC, P-384 EC or RSA; an RSA key is shorter than 2048 bits; or the JWK's `alg` is unsupported or does not match the key type |
| `:inconsistent_key` | The private key does not match the public key |
| `{:alg_mismatch, requested, key_alg}` | The requested algorithm does not fit the key or its declared algorithm |

Error messages never include key material.

Structs returned by `generate/1` and `load!/1` record that the private/public
check passed, as an RFC 7638 thumbprint and a SHA-256 digest of the key
material. Passing such a struct to `attach/2`, `proof/1` or `load!/1` again
skips the check while both still match its `jwk`. A raw JWK map, a `JOSE.JWK`,
a hand-built struct and a struct whose `jwk` was replaced are checked every
time, so loading a stored JWK once and passing the returned struct avoids
repeating the check on every call.

## Algorithm selection

The algorithm a key signs with comes from the JWK's `alg` member, the key
type, and an optional `:alg` passed to `attach/2` or `proof/1`.

A JWK that declares `alg` signs with that algorithm. The accepted values are
`"ES256"` for a P-256 key, `"ES384"` for a P-384 key, and `"PS256"`, `"PS384"`
or `"RS256"` for an RSA key. Any other value, a value that does not fit the
key (`"ES384"` on a P-256 key, `"RS256"` on an EC key, `"ES256"` or `"HS256"`
on an RSA key), or a non-string value raises with reason `:unsupported_key` at
load. A declared `alg` cannot be overridden: a different `:alg` option raises
with reason `{:alg_mismatch, requested, declared}`.

A JWK without `alg` signs with the default for its key type: ES256 for P-256,
ES384 for P-384 and RS256 for RSA. For an unlabeled RSA key, which includes a
key from `generate(:rs256)`, `:alg` selects RSA-PSS:

```elixir
ReqDPoP.attach(request, key: unlabeled_rsa_key, alg: :ps256)
```

A hand-built `%ReqDPoP.Key{jwk: jwk, alg: nil}` infers the algorithm from the
JWK in the same way. A hand-built struct with a nondefault algorithm, such as
`%ReqDPoP.Key{jwk: unlabeled_rsa_jwk, alg: :ps384}`, is an explicit selection.
Loading it raises unless the algorithm fits the key type and agrees with any
`alg` the JWK declares, and a conflicting `:alg` option is rejected.

## Keeping an RSA-PSS choice across restarts

A PS256 or PS384 choice survives an export/load round trip only while the JWK
carries the matching `"alg"` member.

- `generate(:ps256)` and `generate(:ps384)` write the member, so their
  exported JWKs reload with the same algorithm.
- `ReqDPoP.Key.export/1` returns the members the JWK already has. It does not
  add `"alg"` from the surrounding struct, so RSA-PSS selected only through
  `:alg` or a hand-built struct is not in the exported map.
- PEM and other formats without an `alg` field do not retain the choice. An
  RSA key loaded from them is unlabeled and signs RS256.

For durable RSA-PSS, store a JWK whose own `"alg"` is `"PS256"` or `"PS384"`.
A key kept unlabeled on purpose has its algorithm selected again with `:alg`
after every reload. To sign RS256 with a JWK labeled for RSA-PSS, remove or
replace its `"alg"` member before loading; passing `alg: :rs256` with the
label in place raises.

## Public key forms

| Function | Returns |
| --- | --- |
| `ReqDPoP.Key.thumbprint/1` | The RFC 7638 SHA-256 thumbprint, base64url without padding. This is the `jkt` value of a bound access token (RFC 9449 section 6.1) and of the `dpop_jkt` authorization request parameter (section 10). Accepts public keys as well as private ones. |
| `ReqDPoP.Key.public_jwk/1` | The public JWK as a map, with every public member of the loaded JWK, such as `kid`, except `key_ops`. |
| `ReqDPoP.Key.proof_jwk/1` | The public JWK placed in the proof's `jwk` header: only the RFC 7638 thumbprint members (`crv`, `kty`, `x`, `y` for EC; `e`, `kty`, `n` for RSA). |
| `ReqDPoP.Key.jose_jwk/1` | The underlying `JOSE.JWK`. |

`inspect/1` of a `ReqDPoP.Key` shows the algorithm and no key material.
