defmodule ReqDPoP.Error do
  @moduledoc """
  Error raised for invalid DPoP plugin configuration, proof generation, or refused redirects.
  """

  @type t :: %__MODULE__{message: binary(), reason: term()}

  defexception [:message, :reason]
end
