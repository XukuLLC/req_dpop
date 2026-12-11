defmodule ReqDPoPKeyConsistencyTraceTest do
  use ExUnit.Case, async: false

  alias ReqDPoP.Key

  test "runs consistency check once across repeated proof calls with a loaded struct" do
    for alg <- [:es256, :es384, :rs256, :ps256, :ps384] do
      jwk_map = Key.generate(alg) |> Key.export()

      {loaded, load_count} =
        count_consistency_checks(fn ->
          Key.load!(jwk_map)
        end)

      assert load_count == 1

      {_proofs, proof_count} =
        count_consistency_checks(fn ->
          for _ <- 1..5 do
            assert {:ok, proof} =
                     ReqDPoP.proof(key: loaded, htm: :get, htu: "https://api.example.com/r")

            assert is_binary(proof)
            proof
          end
        end)

      assert proof_count == 0
    end
  end

  test "runs consistency check once across repeated proof! calls with a generated struct" do
    for alg <- [:es256, :ps256] do
      {generated, generate_count} =
        count_consistency_checks(fn ->
          Key.generate(alg)
        end)

      assert generate_count == 1

      {_proofs, proof_count} =
        count_consistency_checks(fn ->
          for _ <- 1..5 do
            proof = ReqDPoP.proof!(key: generated, htm: :get, htu: "https://api.example.com/r")
            assert is_binary(proof)
            proof
          end
        end)

      assert proof_count == 0
    end
  end

  test "runs consistency check once across attach/2 and multiple requests including nonce retry" do
    for alg <- [:es256, :ps256] do
      jwk_map = Key.generate(alg) |> Key.export()
      {:ok, counter} = Agent.start_link(fn -> 0 end)

      adapter = fn request ->
        attempt = Agent.get_and_update(counter, fn n -> {n + 1, n + 1} end)

        response =
          if attempt == 1 do
            Req.Response.new(
              status: 401,
              headers: %{
                "dpop-nonce" => ["fresh-nonce"],
                "www-authenticate" => [~s(DPoP error="use_dpop_nonce")]
              }
            )
          else
            Req.Response.new(status: 200, body: "ok")
          end

        {request, response}
      end

      {client, attach_count} =
        count_consistency_checks(fn ->
          Req.new(adapter: adapter, retry: false)
          |> ReqDPoP.attach(key: jwk_map, access_token: "tok")
        end)

      assert attach_count == 1

      {_responses, request_count} =
        count_consistency_checks(fn ->
          for _ <- 1..5 do
            response = Req.get!(client, url: "https://api.example.com/r")
            assert response.status == 200
            response
          end
        end)

      assert request_count == 0
      # First request retried once for the nonce challenge, plus 4 more requests = 6 proofs sent.
      assert Agent.get(counter, & &1) == 6
    end
  end

  test "runs consistency check once when attaching an already-loaded struct" do
    jwk_map = Key.generate(:ps256) |> Key.export()

    {loaded, load_count} = count_consistency_checks(fn -> Key.load!(jwk_map) end)
    assert load_count == 1

    adapter = fn request -> {request, Req.Response.new(status: 200, body: "ok")} end

    {client, attach_count} =
      count_consistency_checks(fn ->
        Req.new(adapter: adapter, retry: false)
        |> ReqDPoP.attach(key: loaded)
      end)

    assert attach_count == 0

    {_responses, request_count} =
      count_consistency_checks(fn ->
        for _ <- 1..3 do
          assert Req.get!(client, url: "https://api.example.com/r").status == 200
        end
      end)

    assert request_count == 0
  end

  test "still runs consistency check for raw JWK maps, JOSE.JWK values, and hand-built structs" do
    jwk_map = Key.generate(:es256) |> Key.export()
    jose_jwk = JOSE.JWK.from_map(jwk_map)

    for input <- [
          jwk_map,
          jose_jwk,
          %Key{jwk: jose_jwk, alg: nil},
          %Key{jwk: jose_jwk, alg: :es256}
        ] do
      {loaded, count} = count_consistency_checks(fn -> Key.load!(input) end)
      assert count == 1
      assert %Key{alg: :es256} = loaded
    end
  end

  defp count_consistency_checks(fun) do
    Code.ensure_loaded!(Key)
    parent = self()
    tracer = spawn_link(fn -> trace_loop(0) end)

    try do
      assert :erlang.trace_pattern({Key, :validate_consistency!, 3}, true, [:local]) == 1
      :erlang.trace(self(), true, [:call, :set_on_spawn, {:tracer, tracer}])
      result = fun.()
      :erlang.trace(self(), false, [:call, :set_on_spawn])
      send(tracer, {:get, parent})

      count =
        receive do
          {:count, count} -> count
        end

      {result, count}
    after
      :erlang.trace(self(), false, [:call, :set_on_spawn])
      :erlang.trace_pattern({Key, :validate_consistency!, 3}, false, [:local])
      send(tracer, :stop)
    end
  end

  defp trace_loop(count) do
    receive do
      {:trace, _pid, :call, {Key, :validate_consistency!, _args}} ->
        trace_loop(count + 1)

      {:get, from} ->
        send(from, {:count, count})
        trace_loop(count)

      :stop ->
        :ok
    end
  end
end
