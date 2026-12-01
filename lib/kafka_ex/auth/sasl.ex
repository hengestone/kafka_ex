defmodule KafkaEx.Auth.SASL do
  @moduledoc """
  SASL authentication orchestrator for KafkaEx.

  Coordinates the SASL authentication flow:
    1. Fetches API versions (if supported by Kafka version)
    2. Performs SASL handshake to negotiate mechanism
    3. Executes mechanism-specific authentication
    4. Manages packet mode switching between raw and length-prefixed

  ## Entry Point

  The `authenticate/2` function is called by `NetworkClient` immediately
  after socket creation when auth configuration is present.
  `authenticate_with_api_versions/3` is the same exchange but also hands back
  the ApiVersions the broker reported, so the client does not have to ask for
  them a second time on the same socket.

  ## Timeouts

  The whole exchange is bounded by `KafkaEx.Config.auth_timeout/0` (default:
  `:request_timeout`, 15s): every `Socket.recv` waits at most for the time
  left before that deadline. Without it a broker that accepts the connection
  but never answers (stalled STS/IdP, auth proxy, half-open connection) would
  block the caller forever — `KafkaEx.Client.init/1` included. On expiry the
  exchange returns `{:error, :timeout}`, i.e. the same atom `Socket.recv`
  returns, so the client's transient-error retry path handles it unchanged.

  ## Version Compatibility

    * Kafka 0.9.x - Skips API versions call (not supported)
    * Kafka 0.10.0+ - Queries API versions for optimal protocol selection
    * Kafka 0.10.2+ - Full SCRAM support available

  ## Internal Flow

    1. Check if API versions should be fetched (based on Kafka version)
    2. Send handshake request with desired mechanism
    3. Delegate to mechanism module for authentication exchange
    4. Return `:ok` or `{:error, reason}` to NetworkClient

  ## Compatibility

  Brokers does not tell you the header mode (legacy vs flexible). 
  Some stacks (older IBP, ZK builds, or auth/proxy layers) still map (apiKey=36, ver=2) to header v1 internally,
  so we cap at v1 for authentication request.

  Another option would be to try v2 and fallback to v1 if we meet such broker.
  """

  require Logger

  alias KafkaEx.Auth.Config
  alias KafkaEx.Auth.SASL.CodecBinary
  alias KafkaEx.Network.Socket

  import Bitwise, only: [&&&: 2]

  @max_corr 0x7FFFFFFF

  @mechanisms %{
    plain: KafkaEx.Auth.SASL.Plain,
    scram: KafkaEx.Auth.SASL.Scram,
    oauthbearer: KafkaEx.Auth.SASL.OAuthBearer,
    msk_iam: KafkaEx.Auth.SASL.MskIam
  }

  # -------- Public API --------

  @spec authenticate(Socket.t(), Config.t()) :: :ok | {:error, term()}
  def authenticate(socket, %Config{} = creds) do
    authenticate(socket, creds, KafkaEx.Config.auth_timeout())
  end

  @doc """
  Same as `authenticate/2` but with an explicit overall deadline.

  `timeout` (ms) bounds the complete exchange — ApiVersions, SaslHandshake and
  every SaslAuthenticate round trip — not each round trip individually.
  `:infinity` disables the bound.
  """
  @spec authenticate(Socket.t(), Config.t(), timeout()) :: :ok | {:error, term()}
  def authenticate(socket, %Config{} = creds, timeout) do
    case authenticate_with_api_versions(socket, creds, timeout) do
      {:ok, _api_versions} -> :ok
      {:error, _reason} = error -> error
    end
  end

  @doc """
  Authenticates the socket and returns the ApiVersions the broker reported.

  The exchange has to ask for the broker's ApiVersions anyway (it picks the
  SaslHandshake/SaslAuthenticate versions from them), so the answer is returned
  instead of being thrown away: `KafkaEx.Client` uses it as the client's
  negotiation and saves one round trip per connection.

  Returns `{:ok, api_versions}` with the `%{api_key => {min_version,
  max_version}}` map the broker sent — an empty map when the response could not
  be parsed, in which case the exchange falls back to v0 for every API and the
  caller has to negotiate versions itself.

  `timeout` (ms) bounds the complete exchange, as in `authenticate/3`.
  """
  @spec authenticate_with_api_versions(Socket.t(), Config.t(), timeout()) :: {:ok, map()} | {:error, term()}
  def authenticate_with_api_versions(socket, %Config{} = creds, timeout \\ KafkaEx.Config.auth_timeout()) do
    deadline = deadline(timeout)

    with {:ok, mech_mod} <- get_mechanism_module(creds),
         {:ok, api_versions} <- fetch_api_versions(socket, deadline),
         handshake_v <- CodecBinary.pick_handshake_version(api_versions),
         # v2 flexible headers support is limited, better play safe now
         auth_v <- api_versions |> CodecBinary.pick_authenticate_version() |> min(1),
         :ok <- perform_handshake(socket, mech_mod, handshake_v, creds, deadline),
         :ok <-
           mech_mod.authenticate(creds, fn bytes -> send_authenticate(socket, bytes, auth_v, deadline) end) do
      Logger.debug("SASL authentication successful")
      {:ok, negotiated_api_versions(api_versions)}
    else
      {:error, reason} = err ->
        Logger.error("SASL authentication failed: #{inspect(reason)}")
        err
    end
  end

  # A parse failure is not fatal (the exchange falls back to v0), but it must
  # not be mistaken for a broker that supports nothing.
  defp negotiated_api_versions(api_versions) when is_map(api_versions), do: api_versions
  defp negotiated_api_versions({:error, _reason}), do: %{}

  # -------- Internals --------

  defp fetch_api_versions(socket, deadline) do
    # With Kayrock-based client, always fetch API versions (Kafka 0.10.0+)
    corr = next_correlation_id()
    req = CodecBinary.api_versions_request(corr, 0)

    case send_and_receive(socket, req, deadline) do
      # Parsing errors keep falling back to the v0 protocol versions (the
      # broker may not implement ApiVersions); only a transport failure
      # (timeout, closed socket) aborts the exchange.
      {:ok, resp} -> {:ok, CodecBinary.parse_api_versions_response(resp, corr)}
      {:error, _} = error -> error
    end
  end

  defp get_mechanism_module(%Config{mechanism: m}) do
    case Map.get(@mechanisms, m) do
      nil -> {:error, {:unsupported_mechanism, m}}
      mod -> {:ok, mod}
    end
  end

  defp perform_handshake(socket, mech_mod, version, %Config{} = creds, deadline) do
    mech = mech_mod.mechanism_name(creds)
    corr = next_correlation_id()
    req = CodecBinary.handshake_request(mech, corr, version)

    with {:ok, resp} <- send_and_receive(socket, req, deadline) do
      CodecBinary.parse_handshake_response(resp, corr, mech, version)
    end
  end

  defp send_and_receive(socket, data, deadline) do
    case remaining(deadline) do
      0 ->
        # Deadline already spent: don't put another request on the wire.
        {:error, :timeout}

      timeout ->
        with :ok <- Socket.send(socket, data),
             {:ok, payload} <- Socket.recv(socket, 0, timeout) do
          {:ok, payload}
        end
    end
  end

  defp send_authenticate(socket, auth_bytes, version, deadline) do
    corr = next_correlation_id()
    req = CodecBinary.authenticate_request(auth_bytes, corr, version)

    with {:ok, resp} <- send_and_receive(socket, req, deadline) do
      CodecBinary.parse_authenticate_response(resp, corr, version)
    end
  end

  defp next_correlation_id do
    :erlang.unique_integer([:positive, :monotonic]) &&& @max_corr
  end

  # Absolute deadline in monotonic milliseconds, so the budget is shared by all
  # round trips of the exchange.

  defp deadline(:infinity), do: :infinity

  defp deadline(timeout) when is_integer(timeout) and timeout >= 0 do
    System.monotonic_time(:millisecond) + timeout
  end

  defp deadline(other) do
    raise ArgumentError, "expected a non-negative timeout in ms or :infinity, got: #{inspect(other)}"
  end

  defp remaining(:infinity), do: :infinity

  defp remaining(deadline) do
    case deadline - System.monotonic_time(:millisecond) do
      left when left > 0 -> left
      _ -> 0
    end
  end
end
