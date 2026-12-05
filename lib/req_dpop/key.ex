defmodule ReqDPoP.Key do
  @moduledoc """
  Helpers for DPoP signing keys.

  Production clients should persist their DPoP key when they need stable
  sender binding across process restarts.

  `inspect/1` shows only the algorithm, never key material.
  """

  alias ReqDPoP.Error

  @type alg :: :es256 | :es384 | :rs256 | :ps256 | :ps384
  @type t :: %__MODULE__{
          jwk: JOSE.JWK.t(),
          alg: alg() | nil,
          alg_source: :declared | :explicit | :inferred | nil
        }

  @derive {Inspect, only: [:alg]}
  defstruct [:jwk, :alg, :alg_source]

  # RFC 7518 sections 3.3 and 3.5: RSA signing keys MUST be at least 2048 bits.
  @min_rsa_bits 2048
  @ps_rsa_bits 3072

  @doc """
  Generates a private signing key for `:es256`, `:es384`, `:ps256`, `:ps384`,
  or `:rs256`.

  When the authorization and resource servers advertise PS256, `:ps256` is
  the preferred interim classical hardening step and generates a 3072-bit key
  with `"alg": "PS256"`. Keep `:es256` when peer support or an existing
  registration requires it. `:rs256` continues to generate a 2048-bit key for
  compatibility. Existing defaults remain `:es256` for P-256 and `:rs256` for
  unlabeled RSA keys. `:es384` provides P-384/SHA-384, while `:ps384` generates
  a 3072-bit RSA key labeled `"PS384"`. None of these algorithms is
  post-quantum.

  Choose the algorithm only when it is advertised by the authorization server's
  `dpop_signing_alg_values_supported` metadata and resource server
  `WWW-Authenticate: DPoP algs="..."` challenges. All five algorithms are
  classical; do not select PS256, ES384, or PS384 without negotiating support.
  """
  @spec generate(alg()) :: t()
  def generate(:es256) do
    %__MODULE__{
      jwk: JOSE.JWK.generate_key({:ec, "P-256"}),
      alg: :es256,
      alg_source: :inferred
    }
  end

  def generate(:es384) do
    %__MODULE__{
      jwk: JOSE.JWK.generate_key({:ec, "P-384"}),
      alg: :es384,
      alg_source: :inferred
    }
  end

  def generate(:rs256) do
    %__MODULE__{
      jwk: JOSE.JWK.generate_key({:rsa, 2048}),
      alg: :rs256,
      alg_source: :inferred
    }
  end

  def generate(:ps256) do
    jwk =
      {:rsa, @ps_rsa_bits}
      |> JOSE.JWK.generate_key()
      |> put_alg("PS256")

    %__MODULE__{jwk: jwk, alg: :ps256, alg_source: :declared}
  end

  def generate(:ps384) do
    jwk =
      {:rsa, @ps_rsa_bits}
      |> JOSE.JWK.generate_key()
      |> put_alg("PS384")

    %__MODULE__{jwk: jwk, alg: :ps384, alg_source: :declared}
  end

  def generate(alg) do
    raise Error,
      reason: {:unsupported_alg, alg},
      message: "unsupported DPoP signing algorithm #{inspect(alg)}"
  end

  @doc """
  Loads a `ReqDPoP.Key` from a key struct, `JOSE.JWK`, or JWK map.

  The key must be a complete private signing key: a P-256 EC key with 32-byte
  coordinates and private value, a P-384 EC key with 48-byte coordinates and
  private value, or an RSA key of at least 2048 bits with `n`, `e`, and `d`.
  A JWK that carries `use` or `key_ops` (RFC 7517 sections 4.2 and 4.3) must
  allow signing: `use` must be `"sig"`, and `key_ops` must be a list of strings
  that contains `"sign"`.

  A JWK `alg` member, when present, is enforced: `"ES256"` for P-256 EC,
  `"ES384"` for P-384 EC, and `"PS256"`, `"PS384"`, or `"RS256"` for RSA.
  Starting in 0.9.0, an RSA JWK declaring
  `"alg": "PS256"` loads as `:ps256` and signs PS256 proofs, while mismatched
  or unsupported declared `alg` values raise `ReqDPoP.Error` with reason
  `:unsupported_key`. Unlabeled RSA JWKs default to `:rs256` for compatibility;
  callers can select `:ps256` or `:ps384` with the `:alg` option. Passing
  `%ReqDPoP.Key{jwk: jwk, alg: nil}` infers the algorithm from the JWK while
  still enforcing any declared JWK `alg`; 0.9.1 restores this direct-struct
  behavior after 0.9.0 rejected it. The RS256 default retained by
  `generate(:rs256)` or by loading an unlabeled RSA JWK remains selectable, so
  callers can later request PS256 or PS384. A nondefault algorithm in a
  hand-built struct is instead an explicit selection: it must be compatible
  with the key type and, when the JWK declares `alg`, agree with that
  declaration. A conflicting caller `:alg` option cannot override it. A key
  with no usage members is accepted. Anything else raises `ReqDPoP.Error` with
  reason `:invalid_key`, `:unsupported_key`, or
  `{:alg_mismatch, requested, key_alg}`. Error messages never include key
  material.
  """
  @spec load!(t() | JOSE.JWK.t() | map()) :: t()
  def load!(%__MODULE__{jwk: %JOSE.JWK{} = jwk, alg: nil}), do: from_jwk!(jwk)

  def load!(%__MODULE__{jwk: %JOSE.JWK{} = jwk, alg: alg} = key) do
    loaded = from_jwk!(jwk)
    selected = select_alg!(loaded, alg)

    %{
      selected
      | alg_source:
          loaded_alg_source(loaded.alg_source, Map.get(key, :alg_source), loaded.alg, alg)
    }
  end

  def load!(%JOSE.JWK{} = jwk), do: from_jwk!(jwk)

  def load!(map) when is_map(map) do
    case from_map(map) do
      {:ok, jwk} -> from_jwk!(jwk)
      :error -> raise Error, reason: :invalid_key, message: "expected a valid JWK map"
    end
  end

  def load!(_other) do
    raise Error, reason: :invalid_key, message: "expected ReqDPoP.Key, JOSE.JWK, or JWK map"
  end

  @doc """
  Returns the underlying `JOSE.JWK`.
  """
  @spec jose_jwk(t()) :: JOSE.JWK.t()
  def jose_jwk(%__MODULE__{jwk: jwk}), do: jwk

  @doc """
  Exports the private JWK as a map.

  This preserves members already carried by the JWK; it does not synthesize an
  `"alg"` member from the surrounding `%ReqDPoP.Key{}`. A PS256 or PS384
  selection held only in a hand-built struct is therefore not durable across
  export/load. For durable RSA-PSS persistence, store a JWK whose own `"alg"`
  is `"PS256"` or `"PS384"` (as the corresponding generator does).
  """
  @spec export(t()) :: map()
  def export(%__MODULE__{jwk: jwk}) do
    jwk
    |> JOSE.JWK.to_map()
    |> elem(1)
  end

  @doc """
  Exports the public JWK as a map.

  The map keeps every public member of the loaded JWK, such as `kid`, except
  `key_ops`: the private key's operations (`sign`) do not describe what its
  public half may do. The proof header uses `proof_jwk/1` instead.
  """
  @spec public_jwk(t()) :: map()
  def public_jwk(%__MODULE__{jwk: jwk}) do
    jwk
    |> JOSE.JWK.to_public_map()
    |> elem(1)
    |> Map.delete("key_ops")
  end

  @doc """
  Returns the public JWK placed in the proof `jwk` header.

  Only the RFC 7638 thumbprint members are included: `crv`, `kty`, `x`, and
  `y` for EC keys; `e`, `kty`, and `n` for RSA keys. Any other member of a
  loaded JWK map stays out of the proof, so application-specific fields never
  travel with it.
  """
  @spec proof_jwk(t()) :: map()
  def proof_jwk(%__MODULE__{jwk: jwk}) do
    jwk
    |> JOSE.JWK.to_thumbprint_map()
    |> elem(1)
  end

  @doc """
  Returns the RFC 7638 SHA-256 JWK thumbprint, base64url unpadded.

  Accepts public keys as well as private ones.
  """
  @spec thumbprint(t() | JOSE.JWK.t() | map()) :: binary()
  def thumbprint(%__MODULE__{jwk: %JOSE.JWK{} = jwk}), do: jose_thumbprint!(jwk)
  def thumbprint(%JOSE.JWK{} = jwk), do: jose_thumbprint!(jwk)

  def thumbprint(map) when is_map(map) do
    case from_map(map) do
      {:ok, jwk} -> jose_thumbprint!(jwk)
      :error -> raise Error, reason: :invalid_key, message: "expected a valid JWK map"
    end
  end

  def thumbprint(_other) do
    raise Error, reason: :invalid_key, message: "expected ReqDPoP.Key, JOSE.JWK, or JWK map"
  end

  @doc false
  def alg_name(:es256), do: "ES256"
  def alg_name(:es384), do: "ES384"
  def alg_name(:rs256), do: "RS256"
  def alg_name(:ps256), do: "PS256"
  def alg_name(:ps384), do: "PS384"

  def alg_name(alg) do
    raise Error,
      reason: {:unsupported_alg, alg},
      message: "unsupported DPoP signing algorithm #{inspect(alg)}"
  end

  @doc false
  @spec select_alg!(t(), term()) :: t()
  def select_alg!(%__MODULE__{} = key, alg) do
    map = jose_call!(fn -> key.jwk |> JOSE.JWK.to_map() |> elem(1) end)

    if compatible_alg?(map, alg) and declared_alg_allows?(map, alg) and
         selected_alg_allows?(key, alg) do
      %{key | alg: alg}
    else
      raise Error,
        reason: {:alg_mismatch, alg, key.alg},
        message:
          "signing algorithm #{inspect(alg)} does not match the key, " <>
            "which signs with #{inspect(key.alg)}"
    end
  end

  defp from_jwk!(%JOSE.JWK{} = jwk) do
    map = jose_call!(fn -> jwk |> JOSE.JWK.to_map() |> elem(1) end)
    {alg, alg_source} = validate!(map)
    validate_usage!(map)
    # The proof header is built from this map on every request; fail here,
    # with a clean error, rather than inside JOSE with key material in the
    # stack trace.
    _thumbprint_map = jose_call!(fn -> JOSE.JWK.to_thumbprint_map(jwk) end)
    %__MODULE__{jwk: jwk, alg: alg, alg_source: alg_source}
  end

  defp validate!(%{"kty" => "EC", "crv" => "P-256"} = map) do
    check!(
      coordinate?(map["x"], 32) and coordinate?(map["y"], 32),
      "P-256 key needs 32-byte x and y coordinates"
    )

    check!(coordinate?(map["d"], 32), "expected a private key: P-256 key needs a 32-byte d")
    infer_alg!(map, :es256)
  end

  defp validate!(%{"kty" => "EC", "crv" => "P-384"} = map) do
    check!(
      coordinate?(map["x"], 48) and coordinate?(map["y"], 48),
      "P-384 key needs 48-byte x and y coordinates"
    )

    check!(coordinate?(map["d"], 48), "expected a private key: P-384 key needs a 48-byte d")
    infer_alg!(map, :es384)
  end

  defp validate!(%{"kty" => "RSA"} = map) do
    bits = modulus_bits(map["n"])
    check!(is_integer(bits) and is_binary(map["e"]), "RSA key needs n and e")
    check!(is_binary(map["d"]), "expected a private key: RSA key needs d")

    if bits < @min_rsa_bits do
      raise Error,
        reason: :unsupported_key,
        message:
          "RSA keys must be at least #{@min_rsa_bits} bits " <>
            "(RFC 7518 sections 3.3 and 3.5)"
    end

    infer_alg!(map, :rs256)
  end

  defp validate!(_map) do
    raise Error,
      reason: :unsupported_key,
      message: "unsupported DPoP key; use a P-256/P-384 EC key or an RSA key"
  end

  defp infer_alg!(map, default) do
    case {default, Map.fetch(map, "alg")} do
      {alg, :error} -> {alg, :inferred}
      {:es256, {:ok, "ES256"}} -> {:es256, :declared}
      {:es384, {:ok, "ES384"}} -> {:es384, :declared}
      {:rs256, {:ok, "RS256"}} -> {:rs256, :declared}
      {:rs256, {:ok, "PS256"}} -> {:ps256, :declared}
      {:rs256, {:ok, "PS384"}} -> {:ps384, :declared}
      _other -> unsupported_jwk_alg!()
    end
  end

  defp unsupported_jwk_alg! do
    raise Error,
      reason: :unsupported_key,
      message: "the JWK alg is unsupported or does not match the key type"
  end

  defp compatible_alg?(%{"kty" => "EC", "crv" => "P-256"}, :es256), do: true
  defp compatible_alg?(%{"kty" => "EC", "crv" => "P-384"}, :es384), do: true

  defp compatible_alg?(%{"kty" => "RSA"}, alg)
       when alg in [:rs256, :ps256, :ps384],
       do: true

  defp compatible_alg?(_map, _alg), do: false

  defp declared_alg_allows?(map, alg) do
    case Map.fetch(map, "alg") do
      :error -> true
      {:ok, declared_alg} -> declared_alg == alg_name(alg)
    end
  end

  defp selected_alg_allows?(%__MODULE__{alg_source: source, alg: key_alg}, alg)
       when source in [:declared, :explicit],
       do: alg == key_alg

  defp selected_alg_allows?(_key, _alg), do: true

  defp loaded_alg_source(:declared, _struct_source, _inferred_alg, _selected_alg),
    do: :declared

  defp loaded_alg_source(_jwk_source, source, _inferred_alg, _selected_alg)
       when source in [:declared, :explicit, :inferred],
       do: source

  defp loaded_alg_source(_jwk_source, _struct_source, alg, alg), do: :inferred
  defp loaded_alg_source(_jwk_source, _struct_source, _inferred_alg, _selected_alg), do: :explicit

  defp put_alg(%JOSE.JWK{} = jwk, alg), do: %{jwk | fields: Map.put(jwk.fields, "alg", alg)}

  # RFC 7517 sections 4.2 and 4.3. A key that says what it is for signs only
  # if that includes signing.
  defp validate_usage!(map) do
    check!(Map.get(map, "use", "sig") == "sig", "the key's use does not allow signing")

    key_ops = Map.get(map, "key_ops", ["sign"])

    check!(
      is_list(key_ops) and Enum.all?(key_ops, &is_binary/1) and "sign" in key_ops,
      "the key's key_ops do not allow signing"
    )
  end

  defp check!(true, _message), do: :ok
  defp check!(false, message), do: raise(Error, reason: :invalid_key, message: message)

  defp coordinate?(value, expected_bytes) when is_binary(value) do
    case Base.url_decode64(value, padding: false) do
      {:ok, decoded} -> byte_size(decoded) == expected_bytes
      :error -> false
    end
  end

  defp coordinate?(_value, _expected_bytes), do: false

  defp modulus_bits(value) when is_binary(value) do
    case Base.url_decode64(value, padding: false) do
      {:ok, bytes} when bytes != "" ->
        bytes |> :binary.decode_unsigned() |> Integer.digits(2) |> length()

      _other ->
        nil
    end
  end

  defp modulus_bits(_value), do: nil

  defp from_map(map), do: safe(fn -> JOSE.JWK.from_map(map) end)

  defp jose_thumbprint!(jwk), do: jose_call!(fn -> JOSE.JWK.thumbprint(jwk) end)

  defp jose_call!(fun) do
    case safe(fun) do
      {:ok, value} -> value
      :error -> raise Error, reason: :invalid_key, message: "JOSE could not process the key"
    end
  end

  defp safe(fun) do
    {:ok, fun.()}
  rescue
    _error -> :error
  end
end
