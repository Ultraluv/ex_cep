defmodule ExCEP.MixProject do
  use Mix.Project

  @version "0.1.3"
  @source_url "https://github.com/Ultraluv/ex_cep"

  def project do
    [
      app: :ex_cep,
      version: @version,
      elixir: "~> 1.15",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description:
        "Pure Elixir implementation of the China Southern Power Grid (CSG) CEP Edge Gateway Plug-and-Play Protocol (TS2.2) with :telemetry instrumentation.",
      package: package(),
      docs: docs()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :ssl, :crypto, :xmerl]
    ]
  end

  defp deps do
    [
      {:jason, "~> 1.4"},
      {:telemetry, "~> 1.4"},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:dialyxir, "~> 1.4", only: :dev, runtime: false}
    ]
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url}
    ]
  end

  defp docs do
    [
      main: "ExCEP",
      extras: ["README.md"]
    ]
  end
end
