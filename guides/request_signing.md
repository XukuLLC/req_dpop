# Request signing

`ReqDPoP.attach/2` adds a request step that signs a proof for every hop, and
response steps that answer nonce challenges and guard redirects. This guide
describes what goes into a proof and what the plugin does as a request moves
through Req.

Calling `attach/2` again on the same request replaces the configuration
without adding a second set of steps.

## Proof contents

A proof is a JWT with the header `typ: "dpop+jwt"`, the signing `alg`, and the
public key in `jwk`. Its claims (RFC 9449 section 4.2):

| Claim | Value |
| --- | --- |
| `htm` | The request method, in upper case |
| `htu` | The target URI. See [Target URI](#target-uri) |
| `iat` | The current time in Unix seconds |
| `jti` | 16 random bytes, base64url without padding, new for every proof |
| `ath` | Present when an access token is sent: SHA-256 over the ASCII access token, base64url without padding |
| `nonce` | Present when a nonce is known. See [Nonce challenges](#nonce-challenges) |

The `jwk` header holds only the RFC 7638 thumbprint members of the key; see
[Keys and signing algorithms](keys_and_algorithms.md#public-key-forms).

## Access token

`:access_token` is a string, a zero-argument function, or a one-argument
function that receives the `Req.Request`. With a token, the plugin sets
`Authorization: DPoP <token>` and adds `ath` to the proof.

- A function runs once per request. Retries and redirects reuse the token the
  first hop sent.
- Without the option, or with a `nil` or empty token, including one a function
  returns, the request is proof-only: no `Authorization` header and no `ath`
  claim.
- Req's `:auth` option also sets `Authorization`. A request with both `:auth`
  and a token fails with reason `{:conflicting_option, :auth}`.
- A string token is kept out of `inspect/1` output for the request, as Req
  does for the `Authorization` header.

## Target URI

`htu` is the request URL in its wire form: lowercase scheme and host, `/` for
an empty path, and no userinfo, query or fragment. The plugin takes it from
the final Req request, after Req has applied `:base_url` and path options. A
URL that is not absolute `http` or `https`, or is not valid UTF-8, fails with
reason `{:invalid_option, :htu}`.

## Target URI override

RFC 9449 section 4.2 defines `htu` as the target URI of the request the proof
is attached to, and by default the plugin signs the URL Req sends the request
to. The two differ when a client connects to one address for a request whose
target is another, for example an internal address with the public authority
in the `Host` header. The server reconstructs the public URI (section 4.3) and
rejects a proof signed for the internal one.

`:origin` replaces the scheme, host and port and keeps the request path:

```elixir
Req.new(base_url: "http://api.internal:4000", headers: [host: "api.example.com"])
|> ReqDPoP.attach(key: key, access_token: access_token, origin: "https://api.example.com")
|> Req.get!(url: "/resource")
# htu: https://api.example.com/resource
```

`:origin` is an `http` or `https` origin with no path, query, fragment or
userinfo. Anything else raises with reason `{:invalid_option, :origin}`.

`:htu` takes a one-argument function of the request and returns the `htu` to
sign, as a string or a `URI`, for cases where the path differs as well, such
as a public path prefix:

```elixir
ReqDPoP.attach(request,
  key: key,
  htu: fn request -> "https://api.example.com/v1" <> request.url.path end
)
```

The result is normalized like any other `htu`. A fixed string is rejected with
reason `{:invalid_option, :htu}`: it would be signed into every request the
client makes, whatever its path. Setting both `:htu` and `:origin` raises with
reason `{:conflicting_option, :origin}`.

An override is correct only when the request's target URI differs from the URL
it is sent to. A server that rejects a correct proof because it reconstructs
its own URI wrongly has a bug in its configuration. Signing the URI that
server computes hides the bug and binds the proof to a URI the request was not
made to.

The override applies to requests sent to the origin of the first hop,
including nonce retries, Req retries and same-origin redirects. A hop to any
other origin, which the plugin signs only under `redirect_trusted: true`,
signs its own URL.

## Nonce challenges

A server can reject a proof that lacks a nonce it supplied (RFC 9449 sections
8 and 9). The plugin treats a response as a nonce challenge when it carries
exactly one `DPoP-Nonce` header, the header value fits the RFC 9449 section 8
nonce syntax and is at most 1024 bytes, and the response has one of these
forms:

- Resource server (section 9): status `401` with a `WWW-Authenticate` header
  whose `DPoP` challenge carries `error="use_dpop_nonce"`.
- Authorization server (section 8): status `400` with a JSON body of
  `{"error": "use_dpop_nonce"}`. This form is recognized on proof-only
  requests.
- Status `400` with the `WWW-Authenticate` form, which some authorization
  servers send.

The `error` parameter is read from the `DPoP` challenge's own parameters. The
parameters of other schemes in the header and text inside quoted strings do
not count.

On a challenge the plugin sends the request again with the nonce in the proof.

- `:retry_on_nonce` defaults to `true`. `false` returns the challenge response
  to the caller.
- `:max_nonce_retries` defaults to `1`. The count is kept per origin.
- Nonces are kept per origin. A hop to another origin does not receive a nonce
  issued by the first.
- A hop that sent no proof does not answer a nonce challenge.
- A JSON challenge body larger than 64 KiB is not inspected. A compressed body
  is decoded only when the request was made with Req's `compressed: true`, the
  same opt-in Req applies to every response body.
- A challenge response that is streaming asynchronously (`into: :self`) is
  cancelled before the retry.

A server nonce is stored on the request that received it and used for the
remaining hops of that request. The plugin does not carry it over to the next
request, so each new request starts without one and can be challenged again.

`:nonce` supplies a nonce up front, as a string or as a function of zero
arguments or of the request. It is the way to send a nonce the application
already holds, for example one a server returned in the `DPoP-Nonce` header of
an earlier response (RFC 9449 section 8.2). A nonce from a challenge takes
precedence over `:nonce` for the origin that sent it.

## Retries and redirects

### One proof per hop

Req re-runs the request pipeline for its `retry` and `redirect` steps. The
plugin signs a new proof each time, for the hop's own method and URL, with a
new `jti` and the current time.

### Cross-origin redirects

On a redirect to another origin, Req removes the `Authorization` header unless
`redirect_trusted: true` is set. The plugin then sends no `DPoP` header
either: a proof for the new origin would be sender-constraint material for the
token Req withheld. Proof-only requests follow the same rule. The redirect
target receives neither the token nor a proof unless `redirect_trusted: true`
is set.

### Refused redirects

For a request that carries a proof, a response step refuses two kinds of
redirect before Req follows them. Each ends the request with a
`ReqDPoP.Error`.

| Redirect | Reason | Lifted by |
| --- | --- | --- |
| From `https` to `http` | `:insecure_redirect` | Nothing. `redirect_trusted: true` and `allow_cross_origin_redirect_with_body: true` do not lift it |
| `307` or `308` to another origin (scheme, host or port) when the request carries a body | `:cross_origin_redirect_with_body` | `allow_cross_origin_redirect_with_body: true`, or Req's `redirect_trusted: true` |

A `307` or `308` redirect keeps the method and body (RFC 9110 sections 15.4.8
and 15.4.9), so following one across origins would replay the body, for
example a token-endpoint `POST` carrying a refresh token or client secret, to
the new origin. The two options that permit it differ in what is sent:

- `allow_cross_origin_redirect_with_body: true`, passed to
  `ReqDPoP.attach/2`, replays the body without the `Authorization` and `DPoP`
  headers.
- Req's `redirect_trusted: true` sends the body together with the token and a
  fresh proof to the new `https` origin.

Same-origin `307` and `308` redirects, cross-origin `307` and `308` redirects
of a request without a body, and cross-origin `301`, `302` and `303` redirects
where Req switches `POST` to `GET` without a body are followed as usual.

For token-endpoint requests where redirects should never be followed, pass
`redirect: false` to Req. The guard does not run then, and the caller receives
the redirect response.

## Proofs without the plugin

`ReqDPoP.proof/1` returns `{:ok, proof}` or `{:error, %ReqDPoP.Error{}}`;
`ReqDPoP.proof!/1` returns the proof or raises.

```elixir
{:ok, proof} =
  ReqDPoP.proof(
    key: key,
    htm: "GET",
    htu: "https://api.example.com/resource",
    access_token: access_token,
    nonce: nonce
  )
```

`:key`, `:htm` and `:htu` are required. `:htu` is an absolute `http` or
`https` URI, as a string or a `URI`, and is normalized as described under
[Target URI](#target-uri). `:access_token` adds `ath`, `:nonce` adds `nonce`,
and `:alg`, `:clock` and `:jti` work as they do in `attach/2`.

The plugin's nonce retry and redirect handling do not apply to a proof built
this way. The caller reads `DPoP-Nonce` from a challenge, builds a new proof
with `:nonce`, and builds a new proof for each request it sends.

## Fixed time and identifiers in tests

`:clock` and `:jti` replace the system clock and the random `jti`, so a test
can assert on exact claims:

```elixir
ReqDPoP.proof!(
  key: key,
  htm: "GET",
  htu: "https://api.example.com/resource",
  clock: fn -> 1_700_000_000 end,
  jti: fn -> "test-jti" end
)
```

`:clock` is an integer or a function that returns Unix seconds. `:jti` is a
string or a function that returns a non-empty string. Both functions take zero
arguments or the request.

Both options are meant for tests. A fixed `jti` repeats across requests, and a
server that stores `jti` values to detect replay (RFC 9449 section 11.1)
rejects the repeats.

## Errors

`ReqDPoP.attach/2` and `ReqDPoP.proof!/1` raise `ReqDPoP.Error`, and
`ReqDPoP.proof/1` returns it in an error tuple. An error while the plugin
signs a request, or a refused redirect, comes back from Req as
`{:error, %ReqDPoP.Error{}}` from the non-bang functions and raises from the
bang functions. The `reason` field takes these values:

| Reason | Meaning |
| --- | --- |
| `:missing_key` | `:key` was not given |
| `:missing_option` | `proof/1` was called without `:htm` or `:htu` |
| `{:invalid_option, name}` | The option `name` has an invalid value, or its function returned one. Covers `:access_token`, `:nonce`, `:retry_on_nonce`, `:max_nonce_retries`, `:allow_cross_origin_redirect_with_body`, `:clock`, `:jti`, `:htm`, `:htu` and `:origin` |
| `{:conflicting_option, :auth}` | Req's `:auth` option and an access token are both set |
| `{:conflicting_option, :origin}` | `:htu` and `:origin` are both set |
| `{:alg_mismatch, requested, key_alg}` | `:alg` does not fit the key or its declared algorithm |
| `{:unsupported_alg, alg}` | `ReqDPoP.Key.generate/1` was called with an unknown algorithm |
| `:invalid_key`, `:unsupported_key`, `:inconsistent_key` | The key did not load. See [Loading a key](keys_and_algorithms.md#loading-a-key) |
| `:signing_failed` | The signing call failed. The message and stack trace leave out key material |
| `:insecure_redirect` | A redirect from `https` to `http` was refused |
| `:cross_origin_redirect_with_body` | A `307` or `308` redirect to another origin of a request with a body was refused |
