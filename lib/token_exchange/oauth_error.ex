defmodule TokenExchange.OAuthError do
  @moduledoc """
  An OAuth 2.0 error as defined in RFC 6749 §5.2 (and extensions such as
  RFC 8628 §3.5 and RFC 8693 §2.2.2).
  """

  defexception [:error, :description, status: 400]

  @type t :: %__MODULE__{error: String.t(), description: String.t() | nil, status: pos_integer()}

  @impl true
  def message(%__MODULE__{error: error, description: nil}), do: error
  def message(%__MODULE__{error: error, description: desc}), do: "#{error}: #{desc}"

  @spec new(String.t(), String.t() | nil, pos_integer()) :: t()
  def new(error, description \\ nil, status \\ 400),
    do: %__MODULE__{error: error, description: description, status: status}

  def invalid_request(desc), do: new("invalid_request", desc)
  def invalid_client(desc \\ "client authentication failed"), do: new("invalid_client", desc, 401)
  def invalid_grant(desc), do: new("invalid_grant", desc)
  def unauthorized_client(desc), do: new("unauthorized_client", desc)
  def unsupported_grant_type(desc), do: new("unsupported_grant_type", desc)
  def invalid_scope(desc), do: new("invalid_scope", desc)
  def invalid_target(desc), do: new("invalid_target", desc)
  def access_denied(desc), do: new("access_denied", desc)

  @spec to_map(t()) :: map()
  def to_map(%__MODULE__{error: error, description: nil}), do: %{error: error}
  def to_map(%__MODULE__{error: error, description: d}), do: %{error: error, error_description: d}
end
