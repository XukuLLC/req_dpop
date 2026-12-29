defmodule ReqDPoP.MixProject do
  @moduledoc false
  use Mix.Project

  @version "0.11.2"
  @url "https://github.com/XukuLLC/req_dpop"
  @maintainers ["Neil Berkman"]

  def project do
    [
      name: "ReqDPoP",
      app: :req_dpop,
      version: @version,
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      description: "Req plugin for OAuth 2.0 DPoP client proof generation.",
      package: package(),
      source_url: @url,
      homepage_url: @url,
      maintainers: @maintainers,
      deps: deps(),
      elixirc_paths: elixirc_paths(Mix.env()),
      docs: docs(),
      aliases: aliases()
    ]
  end

  def cli do
    [
      preferred_envs: [precommit: :test]
    ]
  end

  def application do
    [
      extra_applications: [:crypto, :logger, :public_key]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test_support"]
  defp elixirc_paths(_env), do: ["lib"]

  defp deps do
    [
      {:req, ">= 0.7.0 and < 1.0.0"},
      {:jose, "~> 1.11.13"},

      # Req's HTTP client. Not used directly; the floor keeps consumers off
      # mint releases with open advisories (EEF-CVE-2026-82672, -82728,
      # -82729, -91043, -92103, -94194, fixed by 1.10.2; EEF-CVE-2026-134902,
      # -140329, -142018, -143856, -144881, -144982, fixed by 1.12.0) and off
      # 1.12.0 itself, which raises on OS trust stores holding a certificate
      # OTP cannot decode as a plain certificate.
      {:mint, ">= 1.12.1 and < 2.0.0"},

      # test-only interop: prove generated proofs pass Attesto's server verifier
      # without making Attesto a runtime dependency of this client package.
      attesto_test_dep(),

      # dev / quality
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:quokka, "~> 2.12", only: [:dev, :test], runtime: false}
    ]
  end

  defp attesto_test_dep do
    if System.get_env("ATTESTO_PATH") in ["1", "true"] do
      {:attesto, path: "../attesto", override: true, only: :test, runtime: false}
    else
      {:attesto, "~> 2.39", only: :test, runtime: false}
    end
  end

  defp aliases do
    [
      precommit: [
        "format --check-formatted",
        "compile --warnings-as-errors",
        "credo --strict",
        "test"
      ]
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      source_url: @url,
      extras: [
        "README.md",
        "guides/keys_and_algorithms.md",
        "guides/request_signing.md",
        "guides/upgrade_0_9.md",
        "CHANGELOG.md",
        "LICENSE"
      ],
      groups_for_extras: [
        Guides: ~r/guides\//,
        Changelog: ~r/CHANGELOG\.md/,
        License: ~r/LICENSE/
      ]
    ]
  end

  defp package do
    [
      maintainers: @maintainers,
      licenses: ["MIT"],
      links: %{
        "Changelog" => "https://hexdocs.pm/req_dpop/changelog.html",
        "GitHub" => @url
      },
      files: ~w(lib guides LICENSE mix.exs README.md CHANGELOG.md)
    ]
  end
end
