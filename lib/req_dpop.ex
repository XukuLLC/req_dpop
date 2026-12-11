defmodule ReqDPoP do
  @moduledoc """
  Req plugin for OAuth 2.0 DPoP client proof generation.

  Attach the plugin to a `Req.Request` with `attach/2`:

      key = ReqDPoP.Key.generate(:es256)

      client =
        Req.new(base_url: "https://api.example.com")
        |> ReqDPoP.attach(key: key, access_token: access_token)

      Req.get!(client, url: "/resource")

  Prefer `:ps256` with a newly generated RSA-3072 key as an interim classical
  hardening step when both peers advertise it. Keep `:es256` when peer support
  or an existing registration requires it. Choose an algorithm supported by
  the authorization server's `dpop_signing_alg_values_supported` metadata and
  resource server `WWW-Authenticate: DPoP algs="..."` challenges. ES256,
  ES384, PS256, PS384, and RS256 are classical signature algorithms, not
  post-quantum. ES384 and PS384 are additive options when advertised; existing
  defaults do not change.

  To use proof-only mode for token endpoint requests, omit `:access_token`.

  Every hop of a request gets its own proof. Req re-runs the request pipeline
  for its retry and redirect steps, and the plugin signs a fresh proof for the
  hop's method and URL with a new `jti`. On an untrusted cross-origin redirect
  the plugin follows Req's rule for credentials: Req drops the `Authorization`
  header, and the plugin drops the `DPoP` header, in proof-only mode as well.
  The redirect target receives neither the token nor a proof unless Req's
  `redirect_trusted: true` is set.

  For a request the plugin signs, its response step refuses two classes of
  redirects before Req follows them:

    * any redirect from `https` to `http` fails with `%ReqDPoP.Error{reason:
      :insecure_redirect}`, even when `redirect_trusted: true` or
      `allow_cross_origin_redirect_with_body: true` is set;
    * a `307` or `308` redirect to a different origin (scheme, host, or port)
      when the request carries a body fails with `%ReqDPoP.Error{reason:
      :cross_origin_redirect_with_body}`, unless
      `allow_cross_origin_redirect_with_body: true` or Req's
      `redirect_trusted: true` is set.

  Same-origin redirects and cross-origin `301`/`302`/`303` redirects that drop
  the request body keep working as before.

  ## Target URI override

  RFC 9449 section 4.2 defines `htu` as the target URI of the request the proof
  is attached to, and by default the plugin signs the URL Req sends the request
  to. Those two differ when a client connects to one address for a request
  whose target is another, for example an internal address with the public
  authority in the `Host` header. The server reconstructs the public URI
  (section 4.3) and rejects a proof signed for the internal one.

  `:origin` covers that case by replacing scheme, host and port and keeping the
  request path:

      Req.new(base_url: "http://api.internal:4000", headers: [host: "api.example.com"])
      |> ReqDPoP.attach(key: key, access_token: access_token, origin: "https://api.example.com")

  `:htu` takes a function of the request for anything `:origin` cannot express,
  such as a public path prefix:

      ReqDPoP.attach(request, key: key, htu: fn request -> "https://api.example.com/v1" <> request.url.path end)

  An override is correct only when the request's target URI differs from the
  URL it is sent to. A server that rejects a correct proof because it
  reconstructs its own URI wrongly has a bug in its own configuration; signing
  the URI that server expects hides the bug and binds the proof to a URI the
  request was not made to.

  The override applies to requests sent to the origin of the first hop,
  including nonce retries, Req retries and same-origin redirects. A hop to any
  other origin, which the plugin signs only under `redirect_trusted: true`,
  signs its own URL.
  """

  alias ReqDPoP.Error
  alias ReqDPoP.Key
  alias ReqDPoP.Nonce

  @type alg :: :es256 | :es384 | :rs256 | :ps256 | :ps384
  @type clock :: (-> integer()) | (Req.Request.t() -> integer())
  @type jti :: (-> binary()) | (Req.Request.t() -> binary())
  @type proof_option ::
          {:key, Key.t() | JOSE.JWK.t() | map()}
          | {:access_token, binary() | (-> binary() | nil) | (Req.Request.t() -> binary() | nil)}
          | {:nonce, binary() | (-> binary() | nil) | (Req.Request.t() -> binary() | nil)}
          | {:clock, clock()}
          | {:jti, jti()}
          | {:alg, alg()}

  @type htu_fun :: (Req.Request.t() -> binary() | URI.t())
  @type attach_option ::
          proof_option()
          | {:htu, htu_fun()}
          | {:origin, binary()}
          | {:retry_on_nonce, boolean()}
          | {:max_nonce_retries, non_neg_integer()}
          | {:allow_cross_origin_redirect_with_body, boolean()}

  @default_max_nonce_retries 1
  @option :req_dpop
  @step :req_dpop
  @redirect_statuses [301, 302, 303, 307, 308]
  @body_preserving_redirect_statuses [307, 308]

  @doc """
  Attaches DPoP proof generation to a `Req.Request`.

  Calling `attach/2` again on the same request replaces the configuration
  without adding a second set of steps.

  Options:

    * `:key` - required DPoP private key. Accepts `ReqDPoP.Key`, `JOSE.JWK`,
      or a JWK map. P-256 and P-384 EC keys sign with ES256 and ES384,
      respectively; RSA keys of at least 2048 bits sign with PS256, PS384, or
      RS256. PS256 with a new RSA-3072 key is the preferred interim classical
      hardening step when peers advertise it. Declared JWK `alg` values are
      enforced, and mismatched or unsupported values are rejected. See
      `ReqDPoP.Key.load!/1`.
    * `:access_token` - optional token string or function. When present, the
      plugin adds `Authorization: DPoP ...` and computes the proof `ath` claim.
      An empty string is treated as no token. The function runs once per
      request; retries and redirects reuse the token the first hop sent. Do
      not combine with Req's `:auth` option, which also sets `Authorization`.
    * `:nonce` - optional static nonce or function. A nonce received in a
      server challenge takes precedence for the origin that sent it.
    * `:retry_on_nonce` - retries once on DPoP nonce challenges by default.
    * `:max_nonce_retries` - defaults to `1`, counted per origin.
    * `:allow_cross_origin_redirect_with_body` - defaults to `false`. When
      `false` (and Req's `redirect_trusted: true` is not set), a `307` or `308`
      redirect to a different origin on a signed request that carries a body is
      refused with `%ReqDPoP.Error{reason: :cross_origin_redirect_with_body}`.
      Set to `true` to replay the body across origins without sending the
      `Authorization` or `DPoP` headers. Redirects from `https` to `http` are
      always refused with `:insecure_redirect`.
    * `:clock` - injectable Unix-second clock for tests.
    * `:jti` - injectable JTI generator for tests.
    * `:alg` - optional. Must match the key type and any declared JWK `alg`
      member: `:es256` for P-256 EC keys, `:es384` for P-384 EC keys, or
      `:ps256`, `:ps384`, and `:rs256` for RSA keys. Unlabeled RSA JWKs and
      `generate(:rs256)` default to RS256 for compatibility but allow selecting
      either RSA-PSS algorithm. A nondefault algorithm
      explicitly selected in a hand-built `%ReqDPoP.Key{}` is authoritative
      and a conflicting option is rejected. Choose an algorithm accepted by
      the server's `dpop_signing_alg_values_supported` metadata and
      `WWW-Authenticate` `algs` challenges.
    * `:origin` - optional `http` or `https` origin, such as
      `"https://api.example.com"`, signed into `htu` in place of the scheme,
      host and port of the URL the request is sent to. The request path is
      kept. See "Target URI override" in the module documentation.
    * `:htu` - optional one-argument function that receives the `Req.Request`
      and returns the `htu` to sign, as a string or `URI`. The result is
      normalized like any other `htu`: query and fragment are dropped. A
      static string is rejected, because it would be signed into every request
      the client makes whatever its path. Cannot be combined with `:origin`.
  """
  @spec attach(Req.Request.t(), [attach_option()]) :: Req.Request.t()
  def attach(%Req.Request{} = request, opts) when is_list(opts) do
    config = opts |> config!() |> Map.put(:target, target!(opts))

    request =
      request
      |> Req.Request.register_options([@option])
      |> Req.Request.merge_options([{@option, config}])

    if Keyword.has_key?(request.request_steps, @step) do
      request
    else
      request
      |> Req.Request.append_request_steps([{@step, &put_dpop_headers/1}])
      |> Req.Request.prepend_response_steps(
        req_dpop_nonce_retry: &retry_nonce_challenge/1,
        req_dpop_redirect_guard: &guard_redirect/1
      )
      |> Req.Request.prepend_error_steps(req_dpop_rearm: &rearm_after_error/1)
    end
  end

  @doc """
  Builds a compact DPoP proof JWT.

  Required options are `:key`, `:htm`, and `:htu`. `:access_token` adds `ath`;
  `:nonce` adds `nonce`. `:htu` must be an absolute `http` or `https` URI.
  """
  @spec proof([proof_option() | {:htm, binary() | atom()} | {:htu, binary() | URI.t()}]) ::
          {:ok, binary()} | {:error, Error.t()}
  def proof(opts) when is_list(opts) do
    {:ok, build_proof!(nil, config!(opts), opts)}
  rescue
    error in Error -> {:error, error}
  end

  @doc """
  Builds a compact DPoP proof JWT or raises `ReqDPoP.Error`.
  """
  @spec proof!([proof_option() | {:htm, binary() | atom()} | {:htu, binary() | URI.t()}]) ::
          binary()
  def proof!(opts) when is_list(opts) do
    build_proof!(nil, config!(opts), opts)
  end

  @doc false
  def ath(access_token) when is_binary(access_token) do
    :crypto.hash(:sha256, access_token)
    |> Base.url_encode64(padding: false)
  end

  @doc false
  def normalize_htu(htu) when is_binary(htu) do
    htu
    |> URI.parse()
    |> normalize_htu()
  end

  # RFC 9449 section 4.2: `htu` is the target URI without query and fragment.
  # The target URI (RFC 9110 section 7.1) never carries userinfo, so leaving
  # it in would sign URL-embedded credentials into the proof. Scheme and host
  # are case-insensitive and an empty path means `/` (RFC 3986 section 6.2),
  # which is also what goes on the wire, so both are normalized here.
  def normalize_htu(%URI{scheme: scheme, host: host} = uri)
      when is_binary(scheme) and is_binary(host) and host != "" do
    scheme = String.downcase(scheme)

    if scheme in ["http", "https"] do
      %{
        uri
        | scheme: scheme,
          host: String.downcase(host),
          userinfo: nil,
          query: nil,
          fragment: nil,
          path: path_or_root(uri.path)
      }
      |> URI.to_string()
      |> utf8_htu!()
    else
      invalid_htu!()
    end
  end

  def normalize_htu(%URI{}), do: invalid_htu!()

  # `htu` is a JSON string claim, so it must be valid UTF-8. A redirect
  # `Location` header is raw bytes and need not be; JOSE cannot encode such a
  # claim and fails with an Erlang JSON error.
  defp utf8_htu!(htu) do
    if String.valid?(htu) do
      htu
    else
      raise Error, reason: {:invalid_option, :htu}, message: "htu must be valid UTF-8"
    end
  end

  defp invalid_htu! do
    raise Error,
      reason: {:invalid_option, :htu},
      message: "htu must be an absolute http or https URI with a host"
  end

  defp path_or_root(nil), do: "/"
  defp path_or_root(""), do: "/"
  defp path_or_root(path), do: path

  defp put_dpop_headers(%Req.Request{} = request) do
    config = Req.Request.fetch_option!(request, @option)

    case Req.Request.get_private(request, :req_dpop_token_sent) do
      nil ->
        # First run for this request.
        access_token = resolve_access_token(config.access_token, request)
        check_auth_conflict!(request, access_token)

        request
        |> Req.Request.put_private(:req_dpop_token_sent, is_binary(access_token))
        |> Req.Request.put_private(:req_dpop_origin, origin(request.url))
        |> put_authorization(access_token)
        |> put_proof(config, access_token)

      false ->
        # Proof-only mode, re-run for a retry or redirect. Follow Req's rule
        # for credentials: a cross-origin hop gets nothing unless the caller
        # set `redirect_trusted: true`.
        if same_origin?(request) or request.options[:redirect_trusted] == true do
          put_proof(request, config, nil)
        else
          Req.Request.delete_header(request, "dpop")
        end

      true ->
        # Re-run for a retry or redirect. Req removes the Authorization header
        # when it follows an untrusted cross-origin redirect. The redirect
        # target then gets no proof either: a proof is sender-constraint
        # material for the token that was just withheld.
        case Req.Request.get_header(request, "authorization") do
          ["DPoP " <> access_token] -> put_proof(request, config, access_token)
          _stripped -> Req.Request.delete_header(request, "dpop")
        end
    end
  rescue
    error in Error -> {request, error}
  end

  defp check_auth_conflict!(request, access_token) do
    if is_binary(access_token) and Map.has_key?(request.options, :auth) do
      raise Error,
        reason: {:conflicting_option, :auth},
        message:
          "Req's :auth option and ReqDPoP's :access_token both set the " <>
            "Authorization header; use one of them"
    end
  end

  defp put_authorization(request, nil), do: request

  defp put_authorization(request, access_token) do
    Req.Request.put_header(request, "authorization", "DPoP " <> access_token)
  end

  defp put_proof(request, config, access_token) do
    proof =
      build_proof!(request, config,
        htm: request.method,
        htu: target_uri(request, config.target),
        access_token: access_token,
        nonce: stored_nonce(request) || config.nonce
      )

    Req.Request.put_header(request, "dpop", proof)
  end

  # A target override describes the origin the first hop was sent to. A hop
  # to any other origin signs its own URL.
  defp target_uri(request, nil), do: request.url

  defp target_uri(request, target) do
    if same_origin?(request), do: override_uri(request, target), else: request.url
  end

  defp override_uri(request, {:origin, {scheme, host, port}}) do
    %{request.url | scheme: scheme, host: host, port: port, authority: nil}
  end

  defp override_uri(request, {:htu, fun}) do
    case fun.(request) do
      htu when is_binary(htu) or is_struct(htu, URI) ->
        htu

      _other ->
        raise Error,
          reason: {:invalid_option, :htu},
          message: ":htu must return a string or a URI"
    end
  end

  defp origin(%URI{scheme: scheme, host: host, port: port}), do: {scheme, host, port}

  defp same_origin?(request) do
    origin(request.url) == Req.Request.get_private(request, :req_dpop_origin)
  end

  defp stored_nonce(request) do
    request
    |> Req.Request.get_private(:req_dpop_nonces, %{})
    |> Map.get(origin(request.url))
  end

  defp retry_nonce_challenge({%Req.Request{} = request, %Req.Response{} = response}) do
    config = Req.Request.fetch_option!(request, @option)
    request = rearm(request)
    origin = origin(request.url)

    retries =
      request
      |> Req.Request.get_private(:req_dpop_nonce_retries, %{})
      |> Map.get(origin, 0)

    proof_only? = Req.Request.get_private(request, :req_dpop_token_sent) == false

    with true <- config.retry_on_nonce,
         # A hop that sent no proof has nothing to retry with a nonce.
         true <- Req.Request.get_header(request, "dpop") != [],
         true <- retries < config.max_nonce_retries,
         {:ok, nonce} <- Nonce.challenge_nonce(request, response, proof_only?) do
      cancel_async(response)

      request =
        request
        |> update_private(:req_dpop_nonces, %{}, &Map.put(&1, origin, nonce))
        |> update_private(:req_dpop_nonce_retries, %{}, &Map.put(&1, origin, retries + 1))

      {request, response_or_exception} = Req.Request.run_request(%{request | halted: false})
      Req.Request.halt(request, response_or_exception)
    else
      _ -> {request, response}
    end
  end

  # Runs before Req's redirect step so signed requests never downgrade from
  # https to http or replay a request body across origins on 307/308
  # (RFC 9110 sections 15.4.8 and 15.4.9).
  defp guard_redirect({%Req.Request{} = request, %Req.Response{} = response}) do
    with true <- response.status in @redirect_statuses,
         true <- following_redirects?(request),
         true <- signed_request?(request),
         [location | _] <- Req.Response.get_header(response, "location") do
      config = Req.Request.fetch_option!(request, @option)
      source = normalized_origin(request.url)
      target = request.url |> URI.merge(URI.parse(location)) |> normalized_origin()

      cond do
        https_downgrade?(source, target) ->
          refuse_redirect(
            request,
            response,
            :insecure_redirect,
            "refusing https to http redirect for a DPoP-signed request"
          )

        response.status in @body_preserving_redirect_statuses and source != target and
          has_body?(request) and not cross_origin_body_redirect_allowed?(request, config) ->
          refuse_redirect(
            request,
            response,
            :cross_origin_redirect_with_body,
            "refusing cross-origin redirect with request body for a DPoP-signed request"
          )

        true ->
          {request, response}
      end
    else
      _ -> {request, response}
    end
  end

  defp following_redirects?(request) do
    Keyword.has_key?(request.response_steps, :redirect) and
      case Req.Request.fetch_option(request, :follow_redirects) do
        {:ok, redirect?} -> redirect? == true
        :error -> Req.Request.get_option(request, :redirect, true) == true
      end
  end

  defp signed_request?(request) do
    Req.Request.get_header(request, "dpop") != []
  end

  defp normalized_origin(%URI{scheme: scheme, host: host, port: port}) do
    scheme = if is_binary(scheme), do: String.downcase(scheme), else: scheme
    host = if is_binary(host), do: String.downcase(host), else: host
    port = port || default_port(scheme)
    {scheme, host, port}
  end

  defp default_port("http"), do: 80
  defp default_port("https"), do: 443
  defp default_port(_scheme), do: nil

  defp https_downgrade?({"https", _host, _port}, {"http", _target_host, _target_port}), do: true
  defp https_downgrade?(_source, _target), do: false

  defp has_body?(%Req.Request{body: nil, options: options}) do
    not is_nil(options[:form]) or
      not is_nil(options[:form_multipart]) or
      not is_nil(options[:json])
  end

  defp has_body?(%Req.Request{body: ""}), do: false
  defp has_body?(%Req.Request{body: []}), do: false

  defp has_body?(%Req.Request{body: body}) when is_list(body) do
    :erlang.iolist_size(body) > 0
  rescue
    ArgumentError -> true
  end

  defp has_body?(%Req.Request{body: _body}), do: true

  defp cross_origin_body_redirect_allowed?(request, config) do
    config.allow_cross_origin_redirect_with_body == true or
      request.options[:redirect_trusted] == true
  end

  defp refuse_redirect(request, response, reason, message) do
    cancel_async(response)
    Req.Request.halt(request, %Error{reason: reason, message: message})
  end

  defp update_private(request, key, default, fun) do
    Req.Request.put_private(request, key, fun.(Req.Request.get_private(request, key, default)))
  end

  # Like Req's redirect step: do not leave the challenge's streaming body
  # running while the retry is in flight.
  defp cancel_async(%Req.Response{body: %Req.Response.Async{}} = response) do
    Req.cancel_async_response(response)
  end

  defp cancel_async(_response), do: :ok

  # Req 0.6 re-runs only the request steps left in `current_request_steps`
  # when its retry and redirect steps call `Req.Request.run_request/1`, and
  # none are left once the adapter has run. Queue the DPoP step again so the
  # next hop gets a fresh proof. Req 0.7 dropped the field and re-runs every
  # request step, so there is nothing to queue.
  defp rearm(request) do
    case Map.get(request, :current_request_steps) do
      steps when is_list(steps) ->
        if @step in steps do
          request
        else
          Map.put(request, :current_request_steps, steps ++ [@step])
        end

      _absent ->
        request
    end
  end

  # Req 0.6 routes adapter exceptions through the error steps only, so the
  # response-step re-arm never runs before Req's retry step re-runs the
  # request after a transport error.
  defp rearm_after_error({%Req.Request{} = request, exception}) do
    {rearm(request), exception}
  end

  defp build_proof!(request, config, opts) do
    htm = opts |> required_option!(:htm) |> normalize_htm()
    htu = opts |> required_option!(:htu) |> normalize_htu()
    access_token = resolve_access_token(Keyword.get(opts, :access_token), request)
    nonce = opts |> Keyword.get(:nonce) |> resolve_optional(request) |> validate_nonce!()
    iat = config.clock |> resolve_required(request, :clock) |> validate_iat!()
    jti = config.jti |> resolve_required(request, :jti) |> validate_jti!()

    claims =
      %{"htm" => htm, "htu" => htu, "iat" => iat, "jti" => jti}
      |> maybe_put("ath", access_token && ath(access_token))
      |> maybe_put("nonce", nonce)

    header = %{
      "alg" => Key.alg_name(config.alg),
      "typ" => "dpop+jwt",
      "jwk" => Key.proof_jwk(config.key)
    }

    sign_proof(config.key, config.alg, header, claims)
  end

  # RFC 7518 section 3.5 fixes RSA-PSS salt length to the hash output length.
  # JOSE and OTP normally use that default; pass the value and MGF1 digest
  # explicitly so proof generation does not depend on defaults.
  defp sign_proof(key, :ps256, header, claims) do
    sign_pss_proof(key, header, claims, :sha256, 32)
  end

  defp sign_proof(key, :ps384, header, claims) do
    sign_pss_proof(key, header, claims, :sha384, 48)
  end

  defp sign_proof(key, _alg, header, claims) do
    jwk = Key.jose_jwk(key)
    {_modules, payload} = claims |> JOSE.JWT.from_map() |> JOSE.JWT.to_binary()
    jws = JOSE.JWS.from_map(header)

    signed =
      signing_call!(fn ->
        JOSE.JWS.sign(jwk, payload, jws)
      end)

    signed
    |> JOSE.JWS.compact()
    |> elem(1)
  end

  defp sign_pss_proof(key, header, claims, digest, salt_length) do
    protected = header |> JSON.encode!() |> encode64()
    payload = claims |> JSON.encode!() |> encode64()
    signing_input = protected <> "." <> payload

    private_key = key |> Key.jose_jwk() |> JOSE.JWK.to_key() |> elem(1)

    signature =
      signing_call!(fn ->
        :public_key.sign(signing_input, digest, private_key,
          rsa_padding: :rsa_pkcs1_pss_padding,
          rsa_pss_saltlen: salt_length,
          rsa_mgf1_md: digest
        )
      end)

    signing_input <> "." <> encode64(signature)
  end

  # A new error is raised on purpose instead of `reraise`: a :crypto or
  # :public_key failure carries its arguments, including the private key, in
  # the original stacktrace.
  defp signing_call!(fun) do
    fun.()
  rescue
    _error in [ErlangError, ArgumentError] ->
      # credo:disable-for-next-line Credo.Check.Warning.RaiseInsideRescue
      raise Error,
        reason: :signing_failed,
        message: "failed to sign DPoP proof"
  end

  defp encode64(value) when is_binary(value), do: Base.url_encode64(value, padding: false)

  defp required_option!(opts, key) do
    case Keyword.fetch(opts, key) do
      {:ok, value} when not is_nil(value) ->
        value

      _missing ->
        raise Error,
          reason: :missing_option,
          message: "missing required option #{inspect(key)}"
    end
  end

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, value), do: Map.put(map, key, value)

  defp normalize_htm(method) when is_atom(method) and not is_nil(method) do
    method |> Atom.to_string() |> String.upcase()
  end

  defp normalize_htm(method) when is_binary(method) and method != "" do
    String.upcase(method)
  end

  defp normalize_htm(_method) do
    raise Error, reason: {:invalid_option, :htm}, message: "htm must be an HTTP method"
  end

  defp validate_nonce!(nil), do: nil
  defp validate_nonce!(""), do: nil
  defp validate_nonce!(nonce) when is_binary(nonce), do: nonce

  defp validate_nonce!(_nonce) do
    raise Error, reason: {:invalid_option, :nonce}, message: "nonce must be a string"
  end

  defp validate_iat!(iat) when is_integer(iat), do: iat

  defp validate_iat!(_iat) do
    raise Error, reason: {:invalid_option, :clock}, message: ":clock must produce an integer"
  end

  defp validate_jti!(jti) when is_binary(jti) and jti != "", do: jti

  defp validate_jti!(_jti) do
    raise Error,
      reason: {:invalid_option, :jti},
      message: ":jti must produce a non-empty string"
  end

  defp config!(opts) do
    key =
      opts
      |> Keyword.fetch(:key)
      |> case do
        {:ok, key} -> Key.load!(key)
        :error -> raise Error, reason: :missing_key, message: "missing required option :key"
      end

    alg = Keyword.get(opts, :alg, key.alg)
    key = Key.select_alg!(key, alg)

    %{
      key: key,
      alg: alg,
      access_token: opts |> option!(:access_token, nil, &value_or_fun?/1) |> redact(),
      nonce: option!(opts, :nonce, nil, &value_or_fun?/1),
      retry_on_nonce: option!(opts, :retry_on_nonce, true, &is_boolean/1),
      max_nonce_retries:
        option!(opts, :max_nonce_retries, @default_max_nonce_retries, &non_neg_integer?/1),
      allow_cross_origin_redirect_with_body:
        option!(opts, :allow_cross_origin_redirect_with_body, false, &is_boolean/1),
      clock: option!(opts, :clock, fn -> System.system_time(:second) end, &integer_or_fun?/1),
      jti: option!(opts, :jti, &default_jti/0, &value_or_fun?/1)
    }
  end

  # `:htu` and `:origin` are attach-only: `proof/1` takes `:htu` as the value
  # to sign.
  defp target!(opts) do
    case {Keyword.get(opts, :htu), Keyword.get(opts, :origin)} do
      {nil, nil} ->
        nil

      {htu, nil} when is_function(htu, 1) ->
        {:htu, htu}

      {nil, origin} ->
        {:origin, origin!(origin)}

      {_htu, nil} ->
        raise Error,
          reason: {:invalid_option, :htu},
          message:
            ":htu must be a one-argument function of the request; a fixed value " <>
              "would be signed into every request. Use :origin to replace the origin"

      {_htu, _origin} ->
        raise Error,
          reason: {:conflicting_option, :origin},
          message: ":htu and :origin both set the proof's htu; use one of them"
    end
  end

  # An origin is scheme, host and optional port (RFC 6454). Reuse the htu
  # normalization for the scheme and host rules, then require that nothing
  # else was given.
  defp origin!(origin) when is_binary(origin) do
    uri = URI.parse(origin)
    normalized = uri |> normalize_htu() |> URI.parse()

    if uri.path in [nil, "", "/"] and is_nil(uri.query) and is_nil(uri.fragment) and
         is_nil(uri.userinfo) do
      {normalized.scheme, normalized.host, normalized.port}
    else
      invalid_origin!()
    end
  rescue
    Error -> invalid_origin!()
  end

  defp origin!(_origin), do: invalid_origin!()

  defp invalid_origin! do
    raise Error,
      reason: {:invalid_option, :origin},
      message: ":origin must be an http or https origin such as \"https://api.example.com\""
  end

  defp option!(opts, name, default, valid?) do
    value = Keyword.get(opts, name, default)

    if valid?.(value) do
      value
    else
      raise Error,
        reason: {:invalid_option, name},
        message: "invalid value for option #{inspect(name)}"
    end
  end

  defp value_or_fun?(value) do
    is_nil(value) or is_binary(value) or is_function(value, 0) or is_function(value, 1)
  end

  defp integer_or_fun?(value) do
    is_integer(value) or is_function(value, 0) or is_function(value, 1)
  end

  defp non_neg_integer?(value), do: is_integer(value) and value >= 0

  # Req redacts the Authorization header in `inspect/1`. Keep a plain-string
  # token out of the inspected request options too; a closure inspects as
  # `#Function<...>`.
  defp redact(access_token) when is_binary(access_token), do: fn -> access_token end
  defp redact(other), do: other

  defp resolve_access_token(fun_or_value, request) do
    case resolve_optional(fun_or_value, request) do
      nil ->
        nil

      "" ->
        nil

      access_token when is_binary(access_token) ->
        access_token

      _other ->
        raise Error,
          reason: {:invalid_option, :access_token},
          message: ":access_token must be a string or a function returning one"
    end
  end

  defp resolve_required(fun_or_value, request, name) do
    case resolve_optional(fun_or_value, request) do
      nil ->
        raise Error, reason: {:invalid_option, name}, message: "#{inspect(name)} returned nil"

      value ->
        value
    end
  end

  defp resolve_optional(nil, _request), do: nil
  defp resolve_optional(fun, _request) when is_function(fun, 0), do: fun.()
  defp resolve_optional(fun, request) when is_function(fun, 1), do: fun.(request)
  defp resolve_optional(value, _request), do: value

  defp default_jti do
    16
    |> :crypto.strong_rand_bytes()
    |> Base.url_encode64(padding: false)
  end
end
