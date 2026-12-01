defmodule KafkaEx.Auth.SASL.OAuthBearer do
  @moduledoc """
  SASL/OAUTHBEARER mechanism for Kafka (KIP-255, KIP-342).

  ## Configuration

      KafkaEx.Auth.Config.new(%{
        mechanism: :oauthbearer,
        mechanism_opts: %{
          token_provider: fn -> {:ok, "jwt-token"} end,
          extensions: %{"traceId" => "abc123"}  # optional, KIP-342
        }
      })

  ## Token Provider

  The `token_provider` is a 0-arity function returning:
  - `{:ok, token}` - JWT token string
  - `{:ok, token, expires_in_ms}` - JWT token string and how long it stays
    valid, in milliseconds
  - `{:error, reason}` - failure

  The provider is called on each new connection. A provider that reports a
  lifetime lets `KafkaEx.Auth.TokenCache` reuse the token across connections, so
  a burst of connections costs one identity-provider round trip; see
  `KafkaEx.Auth.TokenCache` for the caching rules (safety skew, single flight,
  invalidation on rejection) and how to turn it off. Providers that return the
  two-element `{:ok, token}` keep the old behaviour: one call per connection.

  ## Rejected Tokens

  A broker that rejects the token answers with an RFC 7628 error challenge, a
  JSON message such as `{"status":"invalid_token"}`, in a response without an
  error code. The client acknowledges it with `%x01` and the broker then fails
  the exchange. `authenticate/2` returns
  `{:error, {:auth_failed, :token_rejected, challenge}}` in that case, and the
  token this connection used is dropped from `KafkaEx.Auth.TokenCache` — only
  that token, so a replacement another connection fetched in the meantime is
  kept.
  """

  @behaviour KafkaEx.Auth.Mechanism

  alias KafkaEx.Auth.Config
  alias KafkaEx.Auth.TokenCache
  alias KafkaEx.Telemetry

  @kvsep <<0x01>>

  @impl true
  def mechanism_name(_config), do: "OAUTHBEARER"

  @impl true
  def authenticate(%Config{mechanism_opts: opts} = config, send_fun) do
    with {:ok, token} <- fetch_token(config) do
      result =
        case send_fun.(build_initial_response(token, opts)) do
          {:ok, challenge} when challenge in [nil, ""] -> :ok
          {:ok, challenge} -> reject_error_challenge(send_fun, challenge)
          {:error, _} = err -> err
        end

      drop_rejected_token(result, config, token)
    end
  end

  # RFC 7628 3.2.2: the broker fails the exchange after the %x01 acknowledgement, so its reply
  # carries no more information than the challenge.
  defp reject_error_challenge(send_fun, challenge) do
    _ = send_fun.(@kvsep)
    {:error, {:auth_failed, :token_rejected, challenge}}
  end

  # A broker-side rejection is the one failure a fresh token can fix, so the
  # token this connection used is dropped from the cache. Only that token is
  # dropped: every broker rejects the same revoked token at once, and the first
  # connection to notice has usually already cached a replacement.
  defp drop_rejected_token({:error, reason} = error, config, token) do
    if auth_failed?(reason), do: TokenCache.invalidate_token(config, token)
    error
  end

  defp drop_rejected_token(result, _config, _token), do: result

  # `{:auth_failed, name}`, `{:auth_failed, name, message, session_ms}` and
  # `{:auth_failed, :token_rejected, challenge}` are the shapes the codec and
  # this module produce.
  defp auth_failed?({:auth_failed, _name}), do: true
  defp auth_failed?({:auth_failed, _name, _detail}), do: true
  defp auth_failed?({:auth_failed, _name, _message, _session_ms}), do: true
  defp auth_failed?(_reason), do: false

  # The provider is called through the token cache: the client connects to every
  # bootstrap broker concurrently, so without it a burst of connections asks the
  # identity provider once per connection. The span covers real provider calls
  # only — a cache hit emits no `[:kafka_ex, :auth, :token]` events.
  defp fetch_token(%Config{mechanism_opts: %{token_provider: provider}} = config) when is_function(provider, 0) do
    TokenCache.fetch(config, fn -> spanned_provider_call(provider) end)
  end

  defp fetch_token(%Config{}), do: {:error, :missing_token_provider}

  defp spanned_provider_call(provider) do
    Telemetry.span([:kafka_ex, :auth, :token], %{mechanism: "OAUTHBEARER"}, fn ->
      {call_provider(provider), %{mechanism: "OAUTHBEARER"}}
    end)
  end

  defp call_provider(provider) do
    case provider.() do
      {:ok, token} when is_binary(token) and byte_size(token) > 0 -> {:ok, token}
      {:ok, token, expires_in_ms} when is_binary(token) and byte_size(token) > 0 -> {:ok, token, expires_in_ms}
      {:ok, _} -> {:error, :invalid_token}
      {:ok, _, _} -> {:error, :invalid_token}
      {:error, _} = err -> err
    end
  end

  # RFC 7628 / KIP-255: "n,,\x01auth=Bearer <token>[\x01ext=val...]\x01\x01"
  defp build_initial_response(token, opts) do
    extensions = Map.get(opts, :extensions, %{})
    "n,,\x01auth=Bearer #{token}#{encode_extensions(extensions)}\x01\x01"
  end

  defp encode_extensions(exts) when map_size(exts) == 0, do: ""

  defp encode_extensions(exts) do
    Enum.map_join(exts, "", fn {k, v} -> "\x01#{k}=#{v}" end)
  end
end
