defmodule TokenExchange.Spiffe.ID do
  @moduledoc """
  SPIFFE ID parsing and matching.

  A SPIFFE ID is a URI such as `spiffe://example.org/ns/prod/sa/orders`: a
  trust domain followed by a workload path. Parsing follows the SPIFFE ID
  specification and is strict on purpose, because these strings decide who a
  caller is.
  """

  @scheme "spiffe://"
  @max_bytes 2048
  @trust_domain ~r/\A[a-z0-9._-]{1,255}\z/
  @segment ~r/\A[a-zA-Z0-9._-]+\z/

  @type t :: %{id: String.t(), trust_domain: String.t(), segments: [String.t()]}

  @doc "Parses a workload SPIFFE ID (a path is required)."
  @spec parse(term()) :: {:ok, t()} | {:error, String.t()}
  def parse(@scheme <> rest = id) when byte_size(id) <= @max_bytes do
    [trust_domain | segments] = String.split(rest, "/")

    cond do
      not valid_trust_domain?(trust_domain) -> {:error, "invalid SPIFFE trust domain"}
      segments == [] -> {:error, "SPIFFE ID has no workload path"}
      not Enum.all?(segments, &valid_segment?/1) -> {:error, "invalid SPIFFE ID path"}
      true -> {:ok, %{id: id, trust_domain: trust_domain, segments: segments}}
    end
  end

  def parse(_), do: {:error, "not a SPIFFE ID"}

  @doc "True if the string uses the `spiffe://` scheme (it may still be malformed)."
  def spiffe?(@scheme <> _), do: true
  def spiffe?(_), do: false

  def valid_trust_domain?(td), do: is_binary(td) and td =~ @trust_domain

  @doc "True for an exact SPIFFE ID, or one ending in `/*`."
  def valid_pattern?(pattern) when is_binary(pattern) do
    case String.split_at(pattern, -2) do
      {@scheme <> trust_domain = prefix, "/*"} ->
        valid_trust_domain?(trust_domain) or match?({:ok, _}, parse(prefix))

      _ ->
        match?({:ok, _}, parse(pattern))
    end
  end

  def valid_pattern?(_), do: false

  @doc """
  Matches a SPIFFE ID against a registered pattern: either an exact ID, or a
  prefix ending in `/*`. Wildcards match whole path segments, so
  `spiffe://example.org/client/*` matches `.../client/123` but neither
  `.../client123` nor `.../client`.
  """
  @spec matches?(String.t(), String.t()) :: boolean()
  def matches?(pattern, id) when is_binary(pattern) and is_binary(id) do
    if String.ends_with?(pattern, "/*"),
      do: String.starts_with?(id, String.trim_trailing(pattern, "*")),
      else: pattern == id
  end

  defp valid_segment?(segment), do: segment =~ @segment and segment not in [".", ".."]
end
