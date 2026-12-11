defmodule ReqDPoPHardeningTest do
  use ExUnit.Case, async: true

  alias ReqDPoP.Key

  @nonce_challenge ~s(DPoP error="use_dpop_nonce")

  describe "nonce challenges" do
    test "retries an RFC 9449 section 8 authorization server challenge" do
      # 400, JSON error body, DPoP-Nonce header, no WWW-Authenticate.
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          _request, 1 -> as_challenge("as-nonce")
          _request, _attempt -> Req.Response.new(status: 200, body: "ok")
        end)

      response = token_request(adapter)

      assert response.status == 200
      [first, second] = requests(log)
      refute Map.has_key?(claims(first), "nonce")
      assert claims(second)["nonce"] == "as-nonce"
      assert claims(second)["htu"] == "https://as.example/token"
    end

    test "decodes a compressed section 8 challenge when the caller opted into compression" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          _request, 1 -> as_challenge("as-nonce", compressed: true)
          _request, _attempt -> Req.Response.new(status: 200, body: "ok")
        end)

      response = token_request(adapter, compressed: true)

      assert response.status == 200
      [_first, second] = requests(log)
      assert claims(second)["nonce"] == "as-nonce"
    end

    test "does not decompress a 400 body the caller did not ask to have compressed" do
      # Req documents decompression as opt-in because of decompression bombs;
      # challenge detection follows the same rule.
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn _request, _attempt -> as_challenge("as-nonce", compressed: true) end)

      response = token_request(adapter)

      assert response.status == 400
      assert length(requests(log)) == 1
    end

    test "does not retry a 400 whose JSON error is something else" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn _request, _attempt ->
          as_challenge("fresh-nonce", body: ~s({"error":"invalid_grant"}))
        end)

      response = token_request(adapter)

      assert response.status == 400
      assert length(requests(log)) == 1
    end

    test "does not retry a 400 with a body that is not JSON" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn _request, _attempt ->
          Req.Response.new(
            status: 400,
            headers: %{"dpop-nonce" => ["fresh-nonce"], "content-type" => ["text/html"]},
            body: "<html>use_dpop_nonce</html>"
          )
        end)

      response = token_request(adapter)

      assert response.status == 400
      assert length(requests(log)) == 1
    end

    test "ignores the section 8 JSON form on resource requests that carry a token" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> as_challenge("as-nonce") end)

      response =
        Req.new(adapter: adapter, retry: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://rs.example/resource")

      assert response.status == 400
      assert length(requests(log)) == 1
    end

    test "rejects server nonces that are not RFC 9449 NQCHAR strings" do
      for bad <- [
            <<255, 254>>,
            "has space",
            ~s(quo"te),
            "back\\slash",
            String.duplicate("n", 1025)
          ] do
        {:ok, log} = Agent.start_link(fn -> [] end)
        adapter = adapter(log, fn _request, _attempt -> rs_challenge(bad) end)

        {:ok, response} =
          Req.new(adapter: adapter, retry: false)
          |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
          |> Req.get(url: "https://rs.example/resource")

        assert response.status == 401
        assert length(requests(log)) == 1
      end
    end

    test "ignores a challenge with more than one DPoP-Nonce header" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn _request, _attempt ->
          Req.Response.new(
            status: 401,
            headers: %{"dpop-nonce" => ["one", "two"], "www-authenticate" => [@nonce_challenge]}
          )
        end)

      response =
        Req.new(adapter: adapter, retry: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://rs.example/resource")

      assert response.status == 401
      assert length(requests(log)) == 1
    end

    test "reads error=use_dpop_nonce only from the DPoP challenge itself" do
      retried = [
        @nonce_challenge,
        ~s(DPoP error=use_dpop_nonce),
        ~s(Bearer realm="api", DPoP error="use_dpop_nonce", error_description="x"),
        ~s(dpop algs="ES256", error="use_dpop_nonce")
      ]

      ignored = [
        ~s(Bearer realm="dpop", error="use_dpop_nonce"),
        ~s(DPoP error="invalid_dpop_proof", error_description="error=use_dpop_nonce"),
        ~s(DPoP error="use_dpop_nonce_later"),
        ~s(DPoP realm="use_dpop_nonce")
      ]

      for value <- retried do
        assert attempts_for_www_authenticate(value) == 2, "expected a retry for #{value}"
      end

      for value <- ignored do
        assert attempts_for_www_authenticate(value) == 1, "expected no retry for #{value}"
      end
    end

    test "scopes server nonces and the retry budget to the origin that issued them" do
      # A challenges, A redirects (trusted) to B, B challenges with its own nonce.
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{host: "a.example"}} = request, _attempt ->
            case claims(request)["nonce"] do
              nil ->
                rs_challenge("nonce-a")

              "nonce-a" ->
                Req.Response.new(status: 302, headers: %{"location" => ["https://b.example/r"]})
            end

          %{url: %{host: "b.example"}} = request, _attempt ->
            case claims(request)["nonce"] do
              nil -> rs_challenge("nonce-b")
              "nonce-b" -> Req.Response.new(status: 200, body: "ok")
            end
        end)

      response =
        Req.new(adapter: adapter, retry: false, redirect_log_level: false, redirect_trusted: true)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://a.example/r")

      assert response.status == 200
      [a1, a2, b1, b2] = requests(log)
      refute Map.has_key?(claims(a1), "nonce")
      assert claims(a2)["nonce"] == "nonce-a"
      refute Map.has_key?(claims(b1), "nonce")
      assert claims(b2)["nonce"] == "nonce-b"
    end

    test "does not answer a nonce challenge from a hop that received no proof" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{host: "api.example.com"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["https://other.example/x"]})

          _request, _attempt ->
            rs_challenge("other-nonce")
        end)

      response =
        Req.new(adapter: adapter, retry: false, redirect_log_level: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://api.example.com/resource")

      assert response.status == 401
      [_first, second] = requests(log)
      assert Req.Request.get_header(second, "dpop") == []
    end
  end

  describe "target URI override" do
    test ":origin replaces scheme, host and port and keeps the path" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter, retry: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), origin: "HTTPS://API.Example.com")
      |> Req.get!(url: "http://api.internal:4000/v1/resource?x=1")

      [request] = requests(log)
      assert request.url.host == "api.internal"
      assert claims(request)["htu"] == "https://api.example.com/v1/resource"
    end

    test ":origin keeps a non-default port" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter, retry: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), origin: "https://api.example.com:8443/")
      |> Req.get!(url: "http://10.0.0.5/resource")

      [request] = requests(log)
      assert claims(request)["htu"] == "https://api.example.com:8443/resource"
    end

    test ":htu receives the request and its result is normalized" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      htu = fn %Req.Request{} = request ->
        "https://API.example.com/public" <> request.url.path <> "?dropped=1#frag"
      end

      Req.new(adapter: adapter, retry: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), htu: htu)
      |> Req.get!(url: "http://api.internal/resource")

      [request] = requests(log)
      assert claims(request)["htu"] == "https://api.example.com/public/resource"
    end

    test ":htu may return a URI" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter, retry: false)
      |> ReqDPoP.attach(
        key: Key.generate(:es256),
        htu: fn request ->
          %{request.url | scheme: "https", host: "api.example.com", port: 443}
        end
      )
      |> Req.get!(url: "http://api.internal:4000/resource")

      [request] = requests(log)
      assert claims(request)["htu"] == "https://api.example.com/resource"
    end

    test "the nonce retry signs the overridden target" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          _request, 1 -> rs_challenge("rs-nonce")
          _request, _attempt -> Req.Response.new(status: 200, body: "ok")
        end)

      response =
        Req.new(adapter: adapter, retry: false)
        |> ReqDPoP.attach(
          key: Key.generate(:es256),
          access_token: "tok",
          origin: "https://api.example.com"
        )
        |> Req.get!(url: "http://api.internal:4000/resource")

      assert response.status == 200
      [first, second] = requests(log)
      assert claims(first)["htu"] == "https://api.example.com/resource"
      assert claims(second)["htu"] == "https://api.example.com/resource"
      assert claims(second)["nonce"] == "rs-nonce"
    end

    test "a same-origin redirect keeps the override and signs the new path" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{path: "/resource"}}, _attempt ->
            Req.Response.new(status: 301, headers: %{"location" => ["/resource/"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), origin: "https://api.example.com")
      |> Req.get!(url: "http://api.internal:4000/resource")

      [_first, second] = requests(log)
      assert claims(second)["htu"] == "https://api.example.com/resource/"
    end

    test "a trusted redirect to another origin signs its own URL" do
      for override <- [
            [origin: "https://api.example.com"],
            [htu: fn request -> "https://api.example.com" <> request.url.path end]
          ] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn
            %{url: %{host: "api.internal"}}, _attempt ->
              Req.Response.new(status: 302, headers: %{"location" => ["https://other.example/x"]})

            _request, _attempt ->
              Req.Response.new(status: 200, body: "ok")
          end)

        Req.new(adapter: adapter, retry: false, redirect_log_level: false, redirect_trusted: true)
        |> ReqDPoP.attach([key: Key.generate(:es256), access_token: "tok"] ++ override)
        |> Req.get!(url: "http://api.internal:4000/resource")

        [first, second] = requests(log)
        assert claims(first)["htu"] == "https://api.example.com/resource"
        assert claims(second)["htu"] == "https://other.example/x"
      end
    end

    test "an untrusted redirect to another origin still gets no proof" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{host: "api.internal"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["https://other.example/x"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), origin: "https://api.example.com")
      |> Req.get!(url: "http://api.internal:4000/resource")

      [_first, second] = requests(log)
      assert Req.Request.get_header(second, "dpop") == []
    end

    test "a static :htu is rejected at attach time" do
      for htu <- [
            "https://api.example.com/resource",
            URI.parse("https://api.example.com/"),
            fn -> "x" end
          ] do
        error =
          assert_raise ReqDPoP.Error, fn ->
            ReqDPoP.attach(Req.new(), key: Key.generate(:es256), htu: htu)
          end

        assert error.reason == {:invalid_option, :htu}
      end
    end

    test ":htu and :origin together are rejected" do
      error =
        assert_raise ReqDPoP.Error, fn ->
          ReqDPoP.attach(Req.new(),
            key: Key.generate(:es256),
            htu: fn request -> request.url end,
            origin: "https://api.example.com"
          )
        end

      assert error.reason == {:conflicting_option, :origin}
    end

    test "an :origin that is not a bare http or https origin is rejected" do
      for origin <- [
            "api.example.com",
            "ftp://api.example.com",
            "https://api.example.com/v1",
            "https://api.example.com?x=1",
            "https://api.example.com#f",
            "https://user@api.example.com",
            "https://",
            :"https://api.example.com"
          ] do
        error =
          assert_raise ReqDPoP.Error, fn ->
            ReqDPoP.attach(Req.new(), key: Key.generate(:es256), origin: origin)
          end

        assert error.reason == {:invalid_option, :origin},
               "expected #{inspect(origin)} to be rejected"
      end
    end

    test "an :htu function that returns something unusable raises ReqDPoP.Error" do
      for result <- [nil, :nope, "/relative"] do
        request =
          Req.new(adapter: fn request -> {request, Req.Response.new(status: 200)} end)
          |> ReqDPoP.attach(key: Key.generate(:es256), htu: fn _request -> result end)

        error =
          assert_raise ReqDPoP.Error, fn -> Req.get!(request, url: "https://api.example.com/") end

        assert error.reason == {:invalid_option, :htu}
      end
    end
  end

  describe "redirects and retries" do
    test "re-signs the proof on a same-origin redirect" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{path: "/resource"}}, _attempt ->
            Req.Response.new(status: 301, headers: %{"location" => ["/resource/"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
      |> Req.get!(url: "https://api.example.com/resource")

      [first, second] = requests(log)
      assert Req.Request.get_header(second, "authorization") == ["DPoP tok"]
      assert claims(first)["htu"] == "https://api.example.com/resource"
      assert claims(second)["htu"] == "https://api.example.com/resource/"
      assert claims(second)["ath"] == ReqDPoP.ath("tok")
      assert claims(first)["jti"] != claims(second)["jti"]
    end

    test "a redirect Location that is not valid UTF-8 returns {:error, %ReqDPoP.Error{}} on Req.get and raises on Req.get!" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{path: "/resource"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["/caf" <> <<0xE9>>]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      request =
        Req.new(adapter: adapter, retry: false, redirect_log_level: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")

      assert {:error, %ReqDPoP.Error{reason: {:invalid_option, :htu}}} =
               Req.get(request, url: "https://api.example.com/resource")

      error =
        assert_raise ReqDPoP.Error, fn ->
          Req.get!(request, url: "https://api.example.com/resource")
        end

      assert error.reason == {:invalid_option, :htu}
      assert [_first, _second] = requests(log)
    end

    test "signs the changed method after a 303 redirect" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{method: :post}, _attempt ->
            Req.Response.new(status: 303, headers: %{"location" => ["/result"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
      |> Req.post!(url: "https://api.example.com/submit", form: [a: "1"])

      [first, second] = requests(log)
      assert claims(first)["htm"] == "POST"
      assert second.method == :get
      assert claims(second)["htm"] == "GET"
      assert claims(second)["htu"] == "https://api.example.com/result"
    end

    test "sends neither the token nor a proof to an untrusted cross-origin redirect" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{host: "api.example.com"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["https://other.example/x"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false)
      |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
      |> Req.get!(url: "https://api.example.com/resource")

      [first, second] = requests(log)
      assert Req.Request.get_header(first, "authorization") == ["DPoP tok"]
      assert second.url.host == "other.example"
      assert Req.Request.get_header(second, "authorization") == []
      assert Req.Request.get_header(second, "dpop") == []
    end

    test "re-signs with the token on a trusted cross-origin redirect" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{host: "api.example.com"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["https://other.example/x"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false, redirect_trusted: true)
      |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
      |> Req.get!(url: "https://api.example.com/resource")

      [first, second] = requests(log)
      assert Req.Request.get_header(second, "authorization") == ["DPoP tok"]
      assert claims(second)["htu"] == "https://other.example/x"
      assert claims(second)["ath"] == ReqDPoP.ath("tok")
      assert claims(first)["jti"] != claims(second)["jti"]
    end

    test "proof-only requests send no proof to an untrusted cross-origin 302 or 303 redirect" do
      for status <- [302, 303] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn
            %{url: %{host: "as.example"}}, _attempt ->
              Req.Response.new(
                status: status,
                headers: %{"location" => ["https://as2.example/token"]}
              )

            _request, _attempt ->
              Req.Response.new(status: 200, body: "ok")
          end)

        response =
          Req.new(adapter: adapter, retry: false, redirect_log_level: false)
          |> ReqDPoP.attach(key: Key.generate(:es256))
          |> Req.post!(
            url: "https://as.example/token",
            form: [grant_type: "refresh_token", refresh_token: "rt-secret"]
          )

        assert response.status == 200
        [first, second] = requests(log)
        assert Req.Request.get_header(first, "dpop") != []
        assert second.url.host == "as2.example"
        assert second.method == :get
        assert second.body == nil
        assert Req.Request.get_header(second, "dpop") == []
      end
    end

    test "allows same-origin 307 and 308 redirects with a request body and re-signs" do
      for status <- [307, 308],
          location <- [
            "https://as.example/token2",
            "https://as.example:443/token2",
            "/token2",
            "//as.example/token2"
          ] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn
            %{url: %{path: "/token"}}, _attempt ->
              Req.Response.new(status: status, headers: %{"location" => [location]})

            _request, _attempt ->
              Req.Response.new(status: 200, body: "ok")
          end)

        response =
          Req.new(adapter: adapter, retry: false, redirect_log_level: false)
          |> ReqDPoP.attach(key: Key.generate(:es256))
          |> Req.post!(
            url: "https://as.example/token",
            form: [grant_type: "refresh_token", refresh_token: "rt-secret"]
          )

        assert response.status == 200
        [first, second] = requests(log)
        assert second.method == :post
        assert second.body =~ "refresh_token=rt-secret"
        assert claims(second)["htu"] == "https://as.example/token2"
        assert claims(second)["htm"] == "POST"
        assert claims(first)["jti"] != claims(second)["jti"]
      end
    end

    test "refuses cross-origin 307 and 308 redirects when the request has a body" do
      cases = [
        {"https://as.example/token", "https://evil.example/collect"},
        {"https://as.example/token", "https://as.example:8443/token"},
        {"https://as.example/token", "//evil.example/collect"},
        {"http://as.example/token", "https://as.example/token"}
      ]

      body_variants = [
        [
          form: [grant_type: "refresh_token", refresh_token: "rt-secret", client_secret: "s3cret"]
        ],
        [json: %{refresh_token: "rt-secret"}],
        [body: "refresh_token=rt-secret"],
        [body: Stream.take(["rt-secret"], 1)]
      ]

      for status <- [307, 308],
          {source_url, location} <- cases,
          body_opts <- body_variants,
          attach_opts <- [
            [key: Key.generate(:es256)],
            [key: Key.generate(:es256), access_token: "tok"]
          ] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn _request, _attempt ->
            Req.Response.new(status: status, headers: %{"location" => [location]})
          end)

        request =
          Req.new(adapter: adapter, retry: false, redirect_log_level: false)
          |> ReqDPoP.attach(attach_opts)

        assert {:error, %ReqDPoP.Error{reason: :cross_origin_redirect_with_body} = error} =
                 Req.post(request, [url: source_url] ++ body_opts)

        refute error.message =~ "rt-secret"
        refute error.message =~ "s3cret"
        assert length(requests(log)) == 1

        raised =
          assert_raise ReqDPoP.Error, fn ->
            Req.post!(request, [url: source_url] ++ body_opts)
          end

        assert raised.reason == :cross_origin_redirect_with_body
        assert length(requests(log)) == 2
      end
    end

    test "allows cross-origin 307 and 308 redirects when the request has no body" do
      for status <- [307, 308], method <- [:get, :post] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn
            %{url: %{host: "as.example"}}, _attempt ->
              Req.Response.new(
                status: status,
                headers: %{"location" => ["https://other.example/x"]}
              )

            _request, _attempt ->
              Req.Response.new(status: 200, body: "ok")
          end)

        response =
          Req.new(adapter: adapter, retry: false, redirect_log_level: false)
          |> ReqDPoP.attach(key: Key.generate(:es256))
          |> Req.request!(method: method, url: "https://as.example/resource")

        assert response.status == 200
        [_first, second] = requests(log)
        assert second.url.host == "other.example"
        assert Req.Request.get_header(second, "dpop") == []
      end
    end

    test "allows cross-origin 307 and 308 redirects with a body when explicitly opted in" do
      for status <- [307, 308] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn
            %{url: %{host: "as.example"}}, _attempt ->
              Req.Response.new(
                status: status,
                headers: %{"location" => ["https://as2.example/token"]}
              )

            _request, _attempt ->
              Req.Response.new(status: 200, body: "ok")
          end)

        response =
          Req.new(adapter: adapter, retry: false, redirect_log_level: false)
          |> ReqDPoP.attach(
            key: Key.generate(:es256),
            access_token: "tok",
            allow_cross_origin_redirect_with_body: true
          )
          |> Req.post!(
            url: "https://as.example/token",
            form: [grant_type: "client_credentials"]
          )

        assert response.status == 200
        [first, second] = requests(log)
        assert Req.Request.get_header(first, "dpop") != []
        assert second.url.host == "as2.example"
        assert second.method == :post
        assert second.body == "grant_type=client_credentials"
        assert Req.Request.get_header(second, "dpop") == []
        assert Req.Request.get_header(second, "authorization") == []
      end
    end

    test "refuses https to http redirects for signed requests" do
      for status <- [301, 302, 303, 307, 308],
          location <- [
            "http://as.example/token",
            "HTTP://as.example/token",
            "http://evil.example/collect"
          ],
          {req_opts, attach_opts} <- [
            {[method: :post, form: [refresh_token: "rt-secret"]], [key: Key.generate(:es256)]},
            {[method: :get], [key: Key.generate(:es256), access_token: "tok"]},
            {[method: :post, form: [refresh_token: "rt-secret"], redirect_trusted: true],
             [key: Key.generate(:es256), allow_cross_origin_redirect_with_body: true]}
          ] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn _request, _attempt ->
            Req.Response.new(status: status, headers: %{"location" => [location]})
          end)

        request =
          Req.new([adapter: adapter, retry: false, redirect_log_level: false] ++ req_opts)
          |> ReqDPoP.attach(attach_opts)

        assert {:error, %ReqDPoP.Error{reason: :insecure_redirect}} =
                 Req.request(request, url: "https://as.example/token")

        assert length(requests(log)) == 1

        raised =
          assert_raise ReqDPoP.Error, fn ->
            Req.request!(request, url: "https://as.example/token")
          end

        assert raised.reason == :insecure_redirect
        assert length(requests(log)) == 2
      end
    end

    test "returns the raw 3xx response when redirect: false is set" do
      for location <- ["http://as.example/token", "https://evil.example/collect"] do
        {:ok, log} = Agent.start_link(fn -> [] end)

        adapter =
          adapter(log, fn _request, _attempt ->
            Req.Response.new(status: 307, headers: %{"location" => [location]})
          end)

        {:ok, response} =
          Req.new(adapter: adapter, retry: false, redirect: false)
          |> ReqDPoP.attach(key: Key.generate(:es256))
          |> Req.post(url: "https://as.example/token", form: [refresh_token: "rt-secret"])

        assert response.status == 307
        assert length(requests(log)) == 1
      end
    end

    test "enforces redirect guard on subsequent signed hops and skips unsigned hops" do
      # Same-origin hop 1 -> hop 2 (signed) -> cross-origin 307 with body -> refused
      {:ok, log1} = Agent.start_link(fn -> [] end)

      adapter1 =
        adapter(log1, fn
          %{url: %{path: "/token"}}, _attempt ->
            Req.Response.new(status: 307, headers: %{"location" => ["/token2"]})

          %{url: %{path: "/token2"}}, _attempt ->
            Req.Response.new(status: 307, headers: %{"location" => ["https://evil.example/x"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      assert {:error, %ReqDPoP.Error{reason: :cross_origin_redirect_with_body}} =
               Req.new(adapter: adapter1, retry: false, redirect_log_level: false)
               |> ReqDPoP.attach(key: Key.generate(:es256))
               |> Req.post(url: "https://as.example/token", form: [refresh_token: "rt-secret"])

      assert length(requests(log1)) == 2

      # Cross-origin 302 hop 1 -> hop 2 (unsigned) -> https to http -> not signed by ReqDPoP
      {:ok, log2} = Agent.start_link(fn -> [] end)

      adapter2 =
        adapter(log2, fn
          %{url: %{host: "as.example"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["https://other.example/a"]})

          %{url: %{scheme: "https", host: "other.example"}}, _attempt ->
            Req.Response.new(status: 302, headers: %{"location" => ["http://other.example/b"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      response =
        Req.new(adapter: adapter2, retry: false, redirect_log_level: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://as.example/resource")

      assert response.status == 200
      [_first, second, third] = requests(log2)
      assert Req.Request.get_header(second, "dpop") == []
      assert third.url.scheme == "http"
      assert Req.Request.get_header(third, "dpop") == []
    end

    test "proof-only requests get a fresh proof on same-origin and trusted redirects" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          %{url: %{host: "as.example"}}, _attempt ->
            Req.Response.new(status: 307, headers: %{"location" => ["https://as2.example/token"]})

          _request, _attempt ->
            Req.Response.new(status: 200, body: "ok")
        end)

      Req.new(adapter: adapter, retry: false, redirect_log_level: false, redirect_trusted: true)
      |> ReqDPoP.attach(key: Key.generate(:es256))
      |> Req.post!(url: "https://as.example/token", form: [grant_type: "client_credentials"])

      [first, second] = requests(log)
      assert Req.Request.get_header(second, "authorization") == []
      assert claims(second)["htu"] == "https://as2.example/token"
      assert claims(second)["htm"] == "POST"
      refute Map.has_key?(claims(second), "ath")
      assert claims(first)["jti"] != claims(second)["jti"]
    end

    test "Req's retry step sends a fresh proof instead of replaying the last one" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter =
        adapter(log, fn
          _request, 1 -> Req.Response.new(status: 503)
          _request, _attempt -> Req.Response.new(status: 200, body: "ok")
        end)

      response =
        Req.new(adapter: adapter, retry_delay: 0, max_retries: 1, retry_log_level: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://api.example.com/resource")

      assert response.status == 200
      [first, second] = requests(log)
      assert Req.Request.get_header(second, "authorization") == ["DPoP tok"]
      assert claims(first)["jti"] != claims(second)["jti"]
      assert claims(second)["htu"] == "https://api.example.com/resource"
    end

    test "a retry after a transport error also gets a fresh proof" do
      {:ok, log} = Agent.start_link(fn -> [] end)

      adapter = fn request ->
        attempt = Agent.get_and_update(log, fn seen -> {length(seen) + 1, [request | seen]} end)

        if attempt == 1 do
          {request, %Req.TransportError{reason: :timeout}}
        else
          {request, Req.Response.new(status: 200, body: "ok")}
        end
      end

      response =
        Req.new(adapter: adapter, retry_delay: 0, max_retries: 1, retry_log_level: false)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
        |> Req.get!(url: "https://api.example.com/resource")

      assert response.status == 200
      [first, second] = requests(log)
      assert claims(first)["jti"] != claims(second)["jti"]
    end
  end

  describe "configuration" do
    test "attaching twice replaces the configuration without duplicating steps" do
      request =
        Req.new()
        |> ReqDPoP.attach(key: Key.generate(:es256))
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "second")

      assert Keyword.keys(request.request_steps) |> Enum.count(&(&1 == :req_dpop)) == 1

      assert Keyword.keys(request.response_steps) |> Enum.count(&(&1 == :req_dpop_nonce_retry)) ==
               1

      assert Keyword.keys(request.response_steps)
             |> Enum.count(&(&1 == :req_dpop_redirect_guard)) == 1

      assert Keyword.keys(request.error_steps) |> Enum.count(&(&1 == :req_dpop_rearm)) == 1

      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)
      Req.get!(%{request | adapter: adapter}, url: "https://api.example.com/r")
      [sent] = requests(log)
      assert Req.Request.get_header(sent, "authorization") == ["DPoP second"]
      assert length(Req.Request.get_header(sent, "dpop")) == 1
    end

    test "rejects option values that would misbehave" do
      key = Key.generate(:es256)

      for {opts, name} <- [
            {[max_nonce_retries: nil], :max_nonce_retries},
            {[max_nonce_retries: -1], :max_nonce_retries},
            {[max_nonce_retries: :infinity], :max_nonce_retries},
            {[retry_on_nonce: "yes"], :retry_on_nonce},
            {[allow_cross_origin_redirect_with_body: "yes"],
             :allow_cross_origin_redirect_with_body},
            {[allow_cross_origin_redirect_with_body: nil],
             :allow_cross_origin_redirect_with_body},
            {[access_token: 123], :access_token},
            {[nonce: %{}], :nonce},
            {[clock: "now"], :clock},
            {[jti: 1], :jti}
          ] do
        error =
          assert_raise ReqDPoP.Error, fn -> ReqDPoP.attach(Req.new(), [key: key] ++ opts) end

        assert error.reason == {:invalid_option, name}
      end

      assert {:error, %ReqDPoP.Error{reason: {:invalid_option, :jti}}} =
               ReqDPoP.proof(key: key, htm: :get, htu: "https://x.example/", jti: fn -> "" end)

      assert {:error, %ReqDPoP.Error{reason: {:invalid_option, :clock}}} =
               ReqDPoP.proof(
                 key: key,
                 htm: :get,
                 htu: "https://x.example/",
                 clock: fn -> "now" end
               )

      assert {:error, %ReqDPoP.Error{reason: :missing_option}} =
               ReqDPoP.proof(key: key, htm: nil, htu: "https://x.example/")

      assert {:error, %ReqDPoP.Error{reason: {:invalid_option, :htm}}} =
               ReqDPoP.proof(key: key, htm: "", htu: "https://x.example/")
    end

    test "refuses to combine Req's :auth with an access token" do
      request =
        Req.new(adapter: fn request -> {request, Req.Response.new(status: 200)} end)
        |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")

      error =
        assert_raise ReqDPoP.Error, fn ->
          Req.get!(request, url: "https://api.example.com/r", auth: {:bearer, "other"})
        end

      assert error.reason == {:conflicting_option, :auth}
    end

    test "allows Req's :auth alongside proof-only mode" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter)
      |> ReqDPoP.attach(key: Key.generate(:es256))
      |> Req.post!(url: "https://as.example/token", auth: {:basic, "id:secret"}, form: [a: "b"])

      [sent] = requests(log)
      assert ["Basic " <> _] = Req.Request.get_header(sent, "authorization")
      refute Map.has_key?(claims(sent), "ath")
    end
  end

  describe "htu" do
    test "signs the wire form of the target URI" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter, base_url: "HTTPS://API.Example.com")
      |> ReqDPoP.attach(key: Key.generate(:es256))
      |> Req.get!()

      [sent] = requests(log)
      assert claims(sent)["htu"] == "https://api.example.com/"
    end

    test "excludes userinfo, query, and fragment" do
      assert ReqDPoP.normalize_htu("https://user:secret@api.example.com/r?x=1#f") ==
               "https://api.example.com/r"
    end

    test "drops the default port and keeps a non-default one" do
      assert ReqDPoP.normalize_htu("https://api.example.com:443/r") == "https://api.example.com/r"

      assert ReqDPoP.normalize_htu("https://api.example.com:8443/r") ==
               "https://api.example.com:8443/r"
    end

    test "rejects relative and non-HTTP URIs" do
      key = Key.generate(:es256)

      for htu <- ["/relative", "api.example.com/r", "ftp://api.example.com/r", "https:///r"] do
        assert {:error, %ReqDPoP.Error{reason: {:invalid_option, :htu}}} =
                 ReqDPoP.proof(key: key, htm: :get, htu: htu),
               "expected #{htu} to be rejected"
      end
    end

    test "rejects a URI that is not valid UTF-8 and keeps percent-encoded bytes" do
      key = Key.generate(:es256)

      for htu <- [
            "https://api.example.com/caf" <> <<0xE9>>,
            "https://caf" <> <<0xE9>> <> ".example/"
          ] do
        assert {:error, %ReqDPoP.Error{reason: {:invalid_option, :htu}}} =
                 ReqDPoP.proof(key: key, htm: :get, htu: htu)
      end

      assert {:ok, proof} =
               ReqDPoP.proof(key: key, htm: :get, htu: "https://api.example.com/caf%E9")

      assert claims(proof)["htu"] == "https://api.example.com/caf%E9"
    end
  end

  describe "key and header hygiene" do
    test "EC proof jwk header carries only RFC 7638 members" do
      key = Key.generate(:es256)

      map =
        key
        |> Key.export()
        |> Map.merge(%{"kid" => "k1", "use" => "sig", "alg" => "ES256", "ext" => "stays home"})

      proof = ReqDPoP.proof!(key: map, htm: :get, htu: "https://api.example.com/r")
      jwk = JOSE.JWT.peek_protected(proof).fields["jwk"]

      assert Map.keys(jwk) == ["crv", "kty", "x", "y"]
      assert Key.thumbprint(map) == Key.thumbprint(key)
      assert Key.public_jwk(Key.load!(map))["kid"] == "k1"
    end

    test "RSA proof jwk header carries only RFC 7638 members" do
      proof =
        ReqDPoP.proof!(key: Key.generate(:rs256), htm: :get, htu: "https://api.example.com/r")

      assert Map.keys(JOSE.JWT.peek_protected(proof).fields["jwk"]) == ["e", "kty", "n"]
    end

    test "thumbprint accepts a public JWK" do
      key = Key.generate(:es256)
      assert Key.thumbprint(Key.public_jwk(key)) == Key.thumbprint(key)
    end

    test "refuses a key whose use or key_ops does not allow signing" do
      private = Key.export(Key.generate(:es256))

      for usage <- [
            %{"use" => "enc"},
            %{"use" => nil},
            %{"key_ops" => ["verify"]},
            %{"key_ops" => []},
            %{"key_ops" => "sign"},
            %{"key_ops" => ["sign", 1]},
            %{"use" => "sig", "key_ops" => ["verify"]}
          ],
          key <- [Map.merge(private, usage), JOSE.JWK.from_map(Map.merge(private, usage))] do
        assert {:error, %ReqDPoP.Error{reason: :invalid_key, message: message}} =
                 ReqDPoP.proof(key: key, htm: :get, htu: "https://api.example.com/r")

        refute message =~ private["d"]
        assert_raise ReqDPoP.Error, fn -> ReqDPoP.attach(Req.new(), key: key) end
      end
    end

    test "signs with a key that declares signing use, and keeps key_ops out of the public JWK" do
      private = Key.export(Key.generate(:es256))

      for usage <- [
            %{"use" => "sig"},
            %{"key_ops" => ["sign"]},
            %{"use" => "sig", "key_ops" => ["verify", "sign"], "kid" => "k1"}
          ] do
        map = Map.merge(private, usage)

        assert {:ok, proof} = ReqDPoP.proof(key: map, htm: :get, htu: "https://api.example.com/r")
        assert Map.keys(JOSE.JWT.peek_protected(proof).fields["jwk"]) == ["crv", "kty", "x", "y"]

        public = Key.public_jwk(Key.load!(map))
        refute Map.has_key?(public, "key_ops")
        refute Map.has_key?(public, "d")
        assert public["use"] == usage["use"]
        assert public["kid"] == usage["kid"]
        assert Key.export(Key.load!(map))["key_ops"] == usage["key_ops"]
      end
    end

    test "an empty access token means proof-only mode" do
      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter)
      |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "")
      |> Req.get!(url: "https://api.example.com/resource")

      [request] = requests(log)
      assert Req.Request.get_header(request, "authorization") == []
      refute Map.has_key?(claims(request), "ath")
    end

    test "rejects key types other than P-256/P-384 EC and RSA" do
      for jwk <- [JOSE.JWK.generate_key({:oct, 32}), JOSE.JWK.generate_key({:ec, "P-521"})] do
        assert {:error, %ReqDPoP.Error{reason: :unsupported_key}} =
                 ReqDPoP.proof(key: jwk, htm: :get, htu: "https://api.example.com/r")
      end
    end

    test "enforces curve-specific ECDSA algorithms and RSA-only PS384" do
      p256 = Key.generate(:es256)
      p384 = Key.generate(:es384)

      for {key, alg, inferred} <- [
            {p256, :es384, :es256},
            {p384, :es256, :es384},
            {p384, :ps384, :es384}
          ] do
        assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, ^alg, ^inferred}}} =
                 ReqDPoP.proof(key: key, alg: alg, htm: :get, htu: "https://api.example.com/r")
      end

      p256_map = Key.export(p256)
      p384_map = Key.export(p384)
      rsa_map = Key.generate(:rs256) |> Key.export()

      for map <- [
            Map.put(p256_map, "alg", "ES384"),
            Map.put(p384_map, "alg", "ES256"),
            Map.put(p384_map, "alg", "PS384"),
            Map.put(rsa_map, "alg", "ES384")
          ] do
        assert {:error, %ReqDPoP.Error{reason: :unsupported_key}} =
                 ReqDPoP.proof(key: map, htm: :get, htu: "https://api.example.com/r")
      end
    end

    test "rejects RSA keys shorter than 2048 bits" do
      error =
        assert_raise ReqDPoP.Error, fn -> Key.load!(JOSE.JWK.generate_key({:rsa, 1024})) end

      assert error.reason == :unsupported_key
    end

    test "rejects public-only and incomplete keys at load time, without echoing them" do
      key = Key.generate(:es256)
      private = Key.export(key)
      secret = private["d"]

      incomplete = [
        Key.public_jwk(key),
        Map.drop(private, ["x", "y"]),
        Map.merge(private, %{"x" => "AAAA", "y" => "BBBB"}),
        Map.put(private, "d", "AAAA"),
        %{"kty" => "EC", "d" => secret},
        Key.generate(:es384) |> Key.public_jwk(),
        Key.generate(:es384) |> Key.export() |> Map.put("x", "AAAA"),
        Key.generate(:rs256) |> Key.public_jwk(),
        Key.generate(:rs256) |> Key.export() |> Map.delete("n")
      ]

      for map <- incomplete do
        error = assert_raise ReqDPoP.Error, fn -> Key.load!(map) end
        assert error.reason in [:invalid_key, :unsupported_key]
        refute inspect(error) =~ secret
        refute inspect(error) =~ "AAAA"
      end
    end

    test "re-validates a hand-built key struct" do
      struct = %Key{jwk: JOSE.JWK.generate_key({:oct, 32}), alg: :es256}

      assert {:error, %ReqDPoP.Error{reason: :unsupported_key}} =
               ReqDPoP.proof(key: struct, htm: :get, htu: "https://api.example.com/r")
    end

    test "rejects an :alg that does not match the key" do
      key = Key.generate(:es256)

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :rs256, :es256}}} =
               ReqDPoP.proof(key: key, alg: :rs256, htm: :get, htu: "https://api.example.com/r")

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :hs256, :es256}}} =
               ReqDPoP.proof(key: key, alg: :hs256, htm: :get, htu: "https://api.example.com/r")
    end

    test "rejects a JWK alg that is unsupported or incompatible with its key" do
      ec = Key.generate(:es256) |> Key.export()
      rsa = Key.generate(:rs256) |> Key.export()

      for map <- [
            Map.put(ec, "alg", "PS256"),
            Map.put(ec, "alg", "RS256"),
            Map.put(rsa, "alg", "ES256"),
            Map.put(rsa, "alg", "HS256"),
            Map.put(rsa, "alg", nil),
            Map.put(rsa, "alg", 256)
          ] do
        assert {:error, %ReqDPoP.Error{reason: :unsupported_key}} =
                 ReqDPoP.proof(key: map, htm: :get, htu: "https://api.example.com/r")
      end
    end

    test "does not let an option or key struct override a declared JWK alg" do
      ps256 = Key.generate(:ps256)
      rs256 = Key.generate(:rs256) |> Key.export() |> Map.put("alg", "RS256")

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :rs256, :ps256}}} =
               ReqDPoP.proof(
                 key: ps256,
                 alg: :rs256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :ps256, :rs256}}} =
               ReqDPoP.proof(
                 key: rs256,
                 alg: :ps256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      hand_built = %Key{jwk: JOSE.JWK.from_map(rs256), alg: :ps256}

      error = assert_raise ReqDPoP.Error, fn -> Key.load!(hand_built) end
      assert error.reason == {:alg_mismatch, :ps256, :rs256}

      hand_built_ps256 = %Key{jwk: Key.jose_jwk(ps256), alg: :rs256}

      error = assert_raise ReqDPoP.Error, fn -> Key.load!(hand_built_ps256) end
      assert error.reason == {:alg_mismatch, :rs256, :ps256}

      unlabeled_ec = Key.generate(:es256) |> Key.export() |> Map.delete("alg")
      incompatible = %Key{jwk: JOSE.JWK.from_map(unlabeled_ec), alg: :ps256}

      error = assert_raise ReqDPoP.Error, fn -> Key.load!(incompatible) end
      assert error.reason == {:alg_mismatch, :ps256, :es256}
    end

    test "does not let an option override an algorithm selected by a key struct" do
      unlabeled_rsa = Key.generate(:rs256) |> Key.export() |> Map.delete("alg")
      selected = %Key{jwk: JOSE.JWK.from_map(unlabeled_rsa), alg: :ps256}

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :rs256, :ps256}}} =
               ReqDPoP.proof(
                 key: selected,
                 alg: :rs256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert {:ok, proof} =
               ReqDPoP.proof(
                 key: selected,
                 alg: :ps256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert JOSE.JWT.peek_protected(proof).alg == {:jose_jws_alg_rsa_pss, :PS256}
    end

    test "a struct-only PS256 selection is not persisted by export and PEM round trips lose the JWK label" do
      unlabeled_rsa = Key.generate(:rs256) |> Key.export() |> Map.delete("alg")
      selected = Key.load!(%Key{jwk: JOSE.JWK.from_map(unlabeled_rsa), alg: :ps256})

      exported = Key.export(selected)
      refute Map.has_key?(exported, "alg")
      assert Key.load!(exported).alg == :rs256

      durable = Map.put(exported, "alg", "PS256")
      assert Key.load!(durable).alg == :ps256

      generated = Key.generate(:ps256)
      {_modules, pem} = generated |> Key.jose_jwk() |> JOSE.JWK.to_pem()
      from_pem = JOSE.JWK.from_pem(pem)

      refute Map.has_key?(from_pem |> JOSE.JWK.to_map() |> elem(1), "alg")
      assert Key.load!(from_pem).alg == :rs256
    end

    test "an explicit nil :alg option is not an inference request" do
      unlabeled_rsa = Key.generate(:rs256) |> Key.export() |> Map.delete("alg")

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, nil, :rs256}}} =
               ReqDPoP.proof(
                 key: unlabeled_rsa,
                 alg: nil,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )
    end

    test "Key.load!/1 infers the algorithm for %ReqDPoP.Key{jwk: jwk, alg: nil} while enforcing declared JWK alg" do
      unlabeled_ec_jwk =
        Key.generate(:es256) |> Key.export() |> Map.delete("alg") |> JOSE.JWK.from_map()

      labeled_ec_jwk =
        Key.generate(:es256) |> Key.export() |> Map.put("alg", "ES256") |> JOSE.JWK.from_map()

      unlabeled_rsa_jwk =
        Key.generate(:rs256) |> Key.export() |> Map.delete("alg") |> JOSE.JWK.from_map()

      labeled_rs256_jwk =
        Key.generate(:rs256) |> Key.export() |> Map.put("alg", "RS256") |> JOSE.JWK.from_map()

      labeled_ps256_jwk = Key.generate(:ps256) |> Key.jose_jwk()

      assert %Key{alg: :es256} = Key.load!(%Key{jwk: unlabeled_ec_jwk, alg: nil})
      assert %Key{alg: :es256} = Key.load!(%Key{jwk: labeled_ec_jwk, alg: nil})
      assert %Key{alg: :rs256} = Key.load!(%Key{jwk: unlabeled_rsa_jwk, alg: nil})
      assert %Key{alg: :rs256} = Key.load!(%Key{jwk: labeled_rs256_jwk, alg: nil})
      assert %Key{alg: :ps256} = Key.load!(%Key{jwk: labeled_ps256_jwk, alg: nil})

      assert {:ok, es256_proof} =
               ReqDPoP.proof(
                 key: %Key{jwk: unlabeled_ec_jwk, alg: nil},
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert JOSE.JWT.peek_protected(es256_proof).alg == {:jose_jws_alg_ecdsa, :ES256}

      assert {:ok, ps256_proof} =
               ReqDPoP.proof(
                 key: %Key{jwk: labeled_ps256_jwk, alg: nil},
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert JOSE.JWT.peek_protected(ps256_proof).alg == {:jose_jws_alg_rsa_pss, :PS256}

      assert {:ok, opt_in_ps256_proof} =
               ReqDPoP.proof(
                 key: %Key{jwk: unlabeled_rsa_jwk, alg: nil},
                 alg: :ps256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert JOSE.JWT.peek_protected(opt_in_ps256_proof).alg == {:jose_jws_alg_rsa_pss, :PS256}

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :rs256, :ps256}}} =
               ReqDPoP.proof(
                 key: %Key{jwk: labeled_ps256_jwk, alg: nil},
                 alg: :rs256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      assert {:error, %ReqDPoP.Error{reason: {:alg_mismatch, :ps256, :rs256}}} =
               ReqDPoP.proof(
                 key: %Key{jwk: labeled_rs256_jwk, alg: nil},
                 alg: :ps256,
                 htm: :get,
                 htu: "https://api.example.com/r"
               )

      {:ok, log} = Agent.start_link(fn -> [] end)
      adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

      Req.new(adapter: adapter, retry: false)
      |> ReqDPoP.attach(key: %Key{jwk: labeled_ps256_jwk, alg: nil})
      |> Req.get!(url: "https://api.example.com/r")

      [attached_request] = requests(log)
      [attached_proof] = Req.Request.get_header(attached_request, "dpop")
      assert JOSE.JWT.peek_protected(attached_proof).alg == {:jose_jws_alg_rsa_pss, :PS256}

      ec_map = Key.generate(:es256) |> Key.export()
      rsa_map = Key.generate(:rs256) |> Key.export()

      for bad_map <- [
            Map.put(ec_map, "alg", "PS256"),
            Map.put(ec_map, "alg", "RS256"),
            Map.put(rsa_map, "alg", "ES256"),
            Map.put(rsa_map, "alg", "HS256"),
            Map.put(rsa_map, "alg", "PS512")
          ] do
        bad_struct = %Key{jwk: JOSE.JWK.from_map(bad_map), alg: nil}
        error = assert_raise ReqDPoP.Error, fn -> Key.load!(bad_struct) end
        assert error.reason == :unsupported_key
      end
    end

    test "runtime application spec includes :public_key for PS256 signing" do
      assert :public_key in Application.spec(:req_dpop, :applications)
    end

    test "invalid key errors do not echo the rejected value" do
      pem = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEsecretsecret\n-----END EC PRIVATE KEY-----"
      error = assert_raise ReqDPoP.Error, fn -> Key.load!(pem) end
      assert error.reason == :invalid_key
      refute inspect(error) =~ "secretsecret"
    end

    test "inspecting a key shows the algorithm only" do
      map = Key.generate(:es256) |> Key.export() |> Map.put("custom_secret", "my-secret-value")
      key = Key.load!(map)
      rendered = inspect(key, limit: :infinity)

      assert rendered =~ "es256"
      refute rendered =~ "my-secret-value"
      refute rendered =~ map["d"]
    end

    test "inspecting the request does not reveal a string access token" do
      request =
        Req.new() |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "super-secret-token")

      refute inspect(request, limit: :infinity) =~ "super-secret-token"
    end
  end

  describe "key consistency" do
    @p256_order 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    @p384_order 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

    test "keys generated by ReqDPoP.Key.generate/1 load across all supported algorithms" do
      for alg <- [:es256, :es384, :rs256, :ps256, :ps384] do
        generated = Key.generate(alg)

        assert %Key{alg: ^alg} = Key.load!(generated)
        assert %Key{alg: ^alg} = generated |> Key.export() |> Key.load!()
        assert %Key{alg: ^alg} = generated |> Key.jose_jwk() |> Key.load!()
      end
    end

    test "rejects EC P-256 and P-384 keys with out-of-range or mismatched private scalar d" do
      for {alg, bytes, order} <- [{:es256, 32, @p256_order}, {:es384, 48, @p384_order}] do
        key = Key.generate(alg) |> Key.export()
        other = Key.generate(alg) |> Key.export()

        zero_d = Base.url_encode64(:binary.copy(<<0>>, bytes), padding: false)
        order_d = Base.url_encode64(:binary.encode_unsigned(order), padding: false)
        max_d = Base.url_encode64(:binary.copy(<<0xFF>>, bytes), padding: false)

        bad_maps = [
          Map.put(key, "d", zero_d),
          Map.put(key, "d", order_d),
          Map.put(key, "d", max_d),
          Map.put(key, "d", other["d"]),
          Map.put(key, "x", other["x"])
        ]

        for bad_map <- bad_maps,
            input <- [
              bad_map,
              JOSE.JWK.from_map(bad_map),
              %Key{jwk: JOSE.JWK.from_map(bad_map), alg: alg}
            ] do
          error = assert_raise ReqDPoP.Error, fn -> Key.load!(input) end
          assert error.reason == :inconsistent_key
          assert_redacted_ec_error(error, key, other, bad_map)

          assert {:error, %ReqDPoP.Error{reason: :inconsistent_key} = proof_error} =
                   ReqDPoP.proof(key: input, htm: :get, htu: "https://api.example.com/r")

          assert_redacted_ec_error(proof_error, key, other, bad_map)

          attach_error =
            assert_raise ReqDPoP.Error, fn -> ReqDPoP.attach(Req.new(), key: input) end

          assert attach_error.reason == :inconsistent_key
        end
      end
    end

    test "rejects RSA keys whose private exponent or CRT members fail consistency checks" do
      rsa = Key.generate(:rs256) |> Key.export()
      other = Key.generate(:rs256) |> Key.export()

      swapped_d = Map.put(rsa, "d", other["d"])
      swapped_priv = Map.merge(rsa, Map.take(other, ["d", "p", "q", "dp", "dq", "qi"]))
      bad_keys = [swapped_d, swapped_priv | corrupt_rsa_keys(rsa)]

      for bad <- bad_keys,
          {alg, jwk_alg} <- [{:rs256, nil}, {:ps256, "PS256"}, {:ps384, "PS384"}] do
        labeled = if jwk_alg, do: Map.put(bad, "alg", jwk_alg), else: bad

        for input <- [
              labeled,
              JOSE.JWK.from_map(labeled),
              %Key{jwk: JOSE.JWK.from_map(bad), alg: alg}
            ] do
          error = assert_raise ReqDPoP.Error, fn -> Key.load!(input) end
          assert error.reason == :inconsistent_key
          assert_redacted_signing_error(error, rsa, bad)
          assert_redacted_signing_error(error, other, bad)

          assert {:error, %ReqDPoP.Error{reason: :inconsistent_key} = proof_error} =
                   ReqDPoP.proof(
                     key: input,
                     alg: alg,
                     htm: :get,
                     htu: "https://api.example.com/r"
                   )

          assert_redacted_signing_error(proof_error, rsa, bad)

          attach_error =
            assert_raise ReqDPoP.Error, fn ->
              ReqDPoP.attach(Req.new(), key: input, alg: alg)
            end

          assert attach_error.reason == :inconsistent_key
        end
      end
    end

    test "loaded and generated structs record the checked thumbprint and reload unchanged without changing exports or inspect output" do
      for alg <- [:es256, :es384, :rs256, :ps256, :ps384] do
        generated = Key.generate(alg)
        exported = Key.export(generated)
        loaded = Key.load!(exported)
        thumbprint = Key.thumbprint(generated)

        assert generated.checked_thumbprint == thumbprint
        assert is_binary(generated.checked_key_digest)
        assert loaded.checked_thumbprint == thumbprint
        assert is_binary(loaded.checked_key_digest)

        assert Key.load!(generated) == generated
        assert Key.load!(loaded) == loaded

        rendered = inspect(loaded, limit: :infinity)
        assert rendered =~ Atom.to_string(alg)
        refute rendered =~ thumbprint
        refute rendered =~ Base.encode16(loaded.checked_key_digest)
        refute rendered =~ exported["d"]

        refute Map.has_key?(Key.export(loaded), "checked_thumbprint")
        refute Map.has_key?(Key.export(loaded), "checked_key_digest")
        refute Map.has_key?(Key.public_jwk(loaded), "checked_thumbprint")
        refute Map.has_key?(Key.public_jwk(loaded), "checked_key_digest")
        refute Map.has_key?(Key.proof_jwk(loaded), "checked_thumbprint")
        refute Map.has_key?(Key.proof_jwk(loaded), "checked_key_digest")

        proof = ReqDPoP.proof!(key: loaded, htm: :get, htu: "https://api.example.com/r")
        assert JOSE.JWT.peek_protected(proof).fields["jwk"] == Key.proof_jwk(loaded)

        request = Req.new() |> ReqDPoP.attach(key: exported)
        stored = request.options.req_dpop.key
        assert stored.checked_thumbprint == thumbprint
        assert stored.checked_key_digest == loaded.checked_key_digest
      end
    end

    test "rejects a loaded struct whose jwk is swapped for an inconsistent key" do
      for alg <- [:es256, :es384] do
        loaded = Key.generate(alg) |> Key.export() |> Key.load!()
        map = Key.export(loaded)
        other = Key.generate(alg) |> Key.export()

        bad_different_pub = other |> Map.put("d", map["d"]) |> JOSE.JWK.from_map()
        bad_same_pub = map |> Map.put("d", other["d"]) |> JOSE.JWK.from_map()

        for tampered <- [
              %{loaded | jwk: bad_different_pub},
              %{loaded | jwk: bad_same_pub},
              %Key{jwk: bad_same_pub, alg: alg, checked_thumbprint: Key.thumbprint(bad_same_pub)}
            ] do
          error = assert_raise ReqDPoP.Error, fn -> Key.load!(tampered) end
          assert error.reason == :inconsistent_key

          assert {:error, %ReqDPoP.Error{reason: :inconsistent_key}} =
                   ReqDPoP.proof(key: tampered, htm: :get, htu: "https://api.example.com/r")

          attach_error =
            assert_raise ReqDPoP.Error, fn -> ReqDPoP.attach(Req.new(), key: tampered) end

          assert attach_error.reason == :inconsistent_key
        end
      end

      other_rsa = Key.generate(:rs256) |> Key.export()
      zero = Base.url_encode64(<<0>>, padding: false)

      for alg <- [:rs256, :ps256, :ps384] do
        loaded = Key.generate(alg) |> Key.export() |> Key.load!()
        map = Key.export(loaded)

        other_with_alg =
          case Map.fetch(map, "alg") do
            {:ok, jwk_alg} -> Map.put(other_rsa, "alg", jwk_alg)
            :error -> other_rsa
          end

        bad_different_pub = other_with_alg |> Map.put("d", map["d"]) |> JOSE.JWK.from_map()
        bad_same_pub = map |> Map.put("d", other_rsa["d"]) |> JOSE.JWK.from_map()
        bad_corrupt_p = map |> Map.put("p", zero) |> JOSE.JWK.from_map()

        for tampered <- [
              %{loaded | jwk: bad_different_pub},
              %{loaded | jwk: bad_same_pub},
              %{loaded | jwk: bad_corrupt_p},
              %Key{jwk: bad_same_pub, alg: alg, checked_thumbprint: Key.thumbprint(bad_same_pub)}
            ] do
          error = assert_raise ReqDPoP.Error, fn -> Key.load!(tampered) end
          assert error.reason == :inconsistent_key

          assert {:error, %ReqDPoP.Error{reason: :inconsistent_key}} =
                   ReqDPoP.proof(
                     key: tampered,
                     alg: alg,
                     htm: :get,
                     htu: "https://api.example.com/r"
                   )

          attach_error =
            assert_raise ReqDPoP.Error, fn ->
              ReqDPoP.attach(Req.new(), key: tampered, alg: alg)
            end

          assert attach_error.reason == :inconsistent_key
        end
      end
    end
  end

  describe "signing failures" do
    test "Req.get/2 returns :signing_failed and Req.get!/2 raises when signing_call! fails on a directly constructed key struct" do
      rsa = Key.generate(:rs256) |> Key.export()
      corrupt_keys = corrupt_rsa_keys(rsa)

      for corrupt <- corrupt_keys, alg <- [:rs256, :ps256, :ps384] do
        {:ok, log} = Agent.start_link(fn -> [] end)
        adapter = adapter(log, fn _request, _attempt -> Req.Response.new(status: 200) end)

        corrupt_key = %Key{
          jwk: JOSE.JWK.from_map(corrupt),
          alg: alg,
          alg_source: :explicit
        }

        request =
          Req.new(adapter: adapter, retry: false)
          |> ReqDPoP.attach(key: rsa, alg: alg, access_token: "secret-access-token")
          |> then(fn req ->
            config = %{req.options.req_dpop | key: corrupt_key}
            Req.Request.merge_options(req, req_dpop: config)
          end)

        assert {:error, %ReqDPoP.Error{reason: :signing_failed} = error} =
                 Req.get(request, url: "https://api.example.com/resource")

        assert_redacted_signing_error(error, rsa, corrupt)
        refute inspect(error, limit: :infinity) =~ "secret-access-token"

        raised =
          assert_raise ReqDPoP.Error, fn ->
            Req.get!(request, url: "https://api.example.com/resource")
          end

        assert raised.reason == :signing_failed
        assert_redacted_signing_error(raised, rsa, corrupt)
        assert requests(log) == []
      end
    end
  end

  defp assert_redacted_ec_error(error, original_ec, other_ec, bad_ec) do
    rendered = inspect(error, limit: :infinity)

    for member <- ["d", "x", "y"] do
      refute rendered =~ original_ec[member]
      refute rendered =~ other_ec[member]
      refute rendered =~ bad_ec[member]
    end
  end

  defp corrupt_rsa_keys(rsa) do
    zero = Base.url_encode64(<<0>>, padding: false)
    n_bytes = Base.url_decode64!(rsa["n"], padding: false)
    prefix = :binary.part(n_bytes, 0, byte_size(n_bytes) - 1)

    even_n =
      Base.url_encode64(prefix <> <<Bitwise.band(:binary.last(n_bytes), 0xFE)>>, padding: false)

    [
      Map.put(rsa, "p", zero),
      Map.put(rsa, "q", zero),
      Map.put(rsa, "n", even_n)
    ]
  end

  defp assert_redacted_signing_error(error, original_rsa, corrupt_rsa) do
    rendered = inspect(error, limit: :infinity)

    for member <- ["d", "p", "q", "dp", "dq", "qi"] do
      refute rendered =~ original_rsa[member]
      refute rendered =~ corrupt_rsa[member]
    end

    refute rendered =~ "EVP_PKEY"
    refute rendered =~ "pkey.c"
    refute rendered =~ "ErlangError"
  end

  defp adapter(log, respond) do
    fn request ->
      attempt = Agent.get_and_update(log, fn seen -> {length(seen) + 1, [request | seen]} end)
      {request, respond.(request, attempt)}
    end
  end

  defp requests(log), do: log |> Agent.get(& &1) |> Enum.reverse()

  defp claims(%Req.Request{} = request) do
    [proof] = Req.Request.get_header(request, "dpop")
    claims(proof)
  end

  defp claims(proof) when is_binary(proof) do
    %JOSE.JWT{fields: fields} = JOSE.JWT.peek_payload(proof)
    fields
  end

  defp token_request(adapter, opts \\ []) do
    Req.new([adapter: adapter, retry: false] ++ opts)
    |> ReqDPoP.attach(key: Key.generate(:es256))
    |> Req.post!(url: "https://as.example/token", form: [grant_type: "client_credentials"])
  end

  defp as_challenge(nonce, opts \\ []) do
    body =
      Keyword.get(
        opts,
        :body,
        ~s({"error":"use_dpop_nonce","error_description":"nonce required"})
      )

    headers = %{"dpop-nonce" => [nonce], "content-type" => ["application/json"]}

    if Keyword.get(opts, :compressed, false) do
      Req.Response.new(
        status: 400,
        headers: Map.put(headers, "content-encoding", ["gzip"]),
        body: :zlib.gzip(body)
      )
    else
      Req.Response.new(status: 400, headers: headers, body: body)
    end
  end

  defp rs_challenge(nonce) do
    Req.Response.new(
      status: 401,
      headers: %{"dpop-nonce" => [nonce], "www-authenticate" => [@nonce_challenge]}
    )
  end

  defp attempts_for_www_authenticate(value) do
    {:ok, log} = Agent.start_link(fn -> [] end)

    adapter =
      adapter(log, fn
        _request, 1 ->
          Req.Response.new(
            status: 401,
            headers: %{"dpop-nonce" => ["n"], "www-authenticate" => [value]}
          )

        _request, _attempt ->
          Req.Response.new(status: 200)
      end)

    Req.new(adapter: adapter, retry: false)
    |> ReqDPoP.attach(key: Key.generate(:es256), access_token: "tok")
    |> Req.get!(url: "https://rs.example/resource")

    length(requests(log))
  end
end
