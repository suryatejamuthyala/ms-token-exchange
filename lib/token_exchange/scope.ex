defmodule TokenExchange.Scope do
  @moduledoc "Helpers for space-delimited OAuth scope strings."

  @spec parse(String.t() | [String.t()] | nil) :: [String.t()]
  def parse(nil), do: []
  def parse(list) when is_list(list), do: list |> Enum.flat_map(&parse/1) |> Enum.uniq()
  def parse(str) when is_binary(str), do: str |> String.split(" ", trim: true) |> Enum.uniq()

  @spec format([String.t()]) :: String.t()
  def format(scopes), do: Enum.join(scopes, " ")

  @doc """
  Resolves the requested scope against an allowed set. When nothing is
  requested `default` is used. Any scope outside `allowed` is an error.
  """
  @spec resolve(String.t() | nil, [String.t()], [String.t()]) ::
          {:ok, [String.t()]} | {:error, TokenExchange.OAuthError.t()}
  def resolve(requested, allowed, default) do
    case parse(requested) do
      [] ->
        {:ok, default}

      scopes ->
        case scopes -- allowed do
          [] ->
            {:ok, scopes}

          bad ->
            {:error, TokenExchange.OAuthError.invalid_scope("scope not allowed: #{format(bad)}")}
        end
    end
  end
end
