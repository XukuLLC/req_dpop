# ReqDPoP

[![Hex.pm](https://img.shields.io/hexpm/v/req_dpop)](https://hex.pm/packages/req_dpop)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/req_dpop)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

ReqDPoP is a [Req](https://hex.pm/packages/req) plugin that signs OAuth 2.0
DPoP proofs ([RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)) for
outgoing requests. Attached to a request, it adds a `DPoP` proof header and,
when given an access token, the `Authorization: DPoP <token>` header that goes
with it.

It is not an OAuth provider, a token store or a full OAuth client. It does not
fetch, refresh or store tokens, and it does not verify proofs. The application
obtains the access token and stores the DPoP key.

## Installation

```elixir
def deps do
  [
    {:req_dpop, "~> 0.11"}
  ]
end
```

ReqDPoP runs on Elixir 1.18 or later with Req 0.7.0 or later. Its `mix.exs`
also sets minimum versions of `jose` (1.11.13) and `mint` (1.12.1), so an
application that adds it resolves past releases of those libraries with known
advisories. The
[security policy](https://github.com/XukuLLC/req_dpop/blob/main/SECURITY.md)
lists the Erlang/OTP patch releases to run on.

## Usage

### Resource requests

Generate a key, attach the plugin with the key and an access token, and make
requests as usual:

```elixir
key = ReqDPoP.Key.generate(:es256)

client =
  Req.new(base_url: "https://api.example.com")
  |> ReqDPoP.attach(key: key, access_token: access_token)

Req.get!(client, url: "/resource")
```

Each request sent through `client` carries:

- `DPoP: <proof-jwt>`, signed with `key`. The proof names the request method
  (`htm`) and URL (`htu`) and holds the hash of the access token (`ath`).
- `Authorization: DPoP <access_token>`

`htm` and `htu` come from the final Req request, after Req has applied
`:base_url` and path options. Per RFC 9449, `htu` leaves out the query string
and fragment.

### Token endpoint requests

Omit `:access_token` to send a proof alone, with no `Authorization` header and
no `ath` claim. This is the form a token request takes (RFC 9449 section 5):

```elixir
Req.new()
|> ReqDPoP.attach(key: key)
|> Req.post!(url: "https://auth.example.com/oauth/token", form: params)
```

The application reads the token from the response and passes it as
`:access_token` on later requests.

`ReqDPoP.attach/2` documents every option.

## Keys and signing algorithms

A generated key exists only in memory. Tokens issued for a DPoP key are bound
to that key (RFC 9449 section 6), so an application that keeps tokens across
restarts stores the key as well:

```elixir
key = ReqDPoP.Key.generate(:es256)
jwk = ReqDPoP.Key.export(key) # private JWK map; store it as a secret
key = ReqDPoP.Key.load!(jwk)
```

`ReqDPoP.Key.generate/1` takes `:es256`, `:es384`, `:ps256`, `:ps384` or
`:rs256`. The `:key` option also accepts a `JOSE.JWK` or a JWK map. Choose an
algorithm that both the authorization server and the resource server
advertise; ReqDPoP does not read server metadata or switch algorithms on its
own.

[Keys and signing algorithms](guides/keys_and_algorithms.md) covers choosing
an algorithm, what is validated when a key loads, how a JWK's `alg` member is
enforced, and keeping an RSA-PSS choice across restarts.

## Nonce challenges

When a server answers with a DPoP nonce challenge (RFC 9449 sections 8 and 9),
the plugin retries the request once with the server's nonce in the proof. This
is on by default; `:retry_on_nonce` and `:max_nonce_retries` change it.

A server nonce is used for the rest of the request that received it and is not
carried over to the next request. `:nonce` supplies a nonce the application
already holds. See
[Nonce challenges](guides/request_signing.md#nonce-challenges).

## Retries and redirects

Each hop of a request gets its own proof for the hop's method and URL with a
fresh `jti`, including hops made by Req's `retry` and `redirect` steps. When
Req removes `Authorization` on an untrusted cross-origin redirect, the plugin
removes the `DPoP` header too.

Two kinds of redirect are refused with a `ReqDPoP.Error` before Req follows
them: any redirect from `https` to `http`, and a `307` or `308` redirect to
another origin of a request that carries a body. See
[Retries and redirects](guides/request_signing.md#retries-and-redirects) for
the exact rules and the options that relax the second one.

## Target URI override

By default the proof's `htu` is the URL Req sends the request to. When a
client connects to one address for a request whose target URI is another, for
example an internal address with the public authority in `Host`, `:origin`
signs the public scheme, host and port in its place, and `:htu` takes a
function for cases where the path differs as well. See
[Target URI override](guides/request_signing.md#target-uri-override).

## Proofs without the plugin

`ReqDPoP.proof/1` and `ReqDPoP.proof!/1` build a proof JWT directly, for use
with an HTTP client other than Req:

```elixir
{:ok, proof} =
  ReqDPoP.proof(key: key, htm: "POST", htu: "https://auth.example.com/oauth/token")
```

`:access_token` adds `ath` and `:nonce` adds `nonce`. Nonce retries and
per-hop signing happen only in the plugin; code that calls `proof/1` does both
itself.

## Errors

Invalid options and keys raise `ReqDPoP.Error` from `ReqDPoP.attach/2`. A
failure while a request is being signed, or a refused redirect, comes back
from Req as `{:error, %ReqDPoP.Error{}}` from `Req.get/2` and the other
non-bang functions, and raises from the bang functions. The `reason` field
identifies the failure; [Errors](guides/request_signing.md#errors) lists the
reasons.

## Security notes

- Do not log access tokens or private JWKs. `inspect/1` of a `ReqDPoP.Key`
  shows only the algorithm, and a string `:access_token` is kept out of
  `inspect/1` output for the request.
- Do not store access tokens in global state. Pass `:access_token` per client,
  as a string or a function.
- The proof's `jwk` header carries only the RFC 7638 thumbprint members of the
  key. Other members of a loaded JWK, such as `kid`, stay out of the proof.
- Req's `:auth` option and `:access_token` both set `Authorization`. A request
  with both fails with reason `{:conflicting_option, :auth}`.
- ES256, ES384, PS256, PS384 and RS256 are classical signature algorithms.
  None is post-quantum.
- The
  [security policy](https://github.com/XukuLLC/req_dpop/blob/main/SECURITY.md)
  holds the Erlang/OTP runtime floor, the post-quantum deployment posture and
  how to report a vulnerability.

## Upgrading

The [changelog](CHANGELOG.md) records the behavior changes in each release.
[Upgrading from 0.8 to 0.9.x](guides/upgrade_0_9.md) covers the change in how
a JWK's `alg` member is treated.

## Development

The test suite checks generated proofs against Attesto's DPoP verifier, a
test-only dependency; Attesto is not required at runtime. Three more interop
tests run Python verifiers (`auth0-api-python` and `authlib`, at the versions
pinned in `.github/workflows/elixir.yml`). Without `python3` and those
packages the three tests are skipped; with `CI` set they fail.

```sh
mix format --check-formatted
mix compile --warnings-as-errors
mix credo --strict
mix test
mix docs
mix hex.build
```

`mix precommit` runs the first four.

## License

MIT. See [LICENSE](LICENSE).
