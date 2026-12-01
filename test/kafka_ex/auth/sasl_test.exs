defmodule KafkaEx.Auth.SASLTest do
  # NOT async: mutates the global :kafka_ex env (:auth_timeout).
  #
  # These tests talk to a hand-rolled "broker" over real TCP sockets instead of
  # a Kafka cluster: the SASL exchange is plain wire protocol (ApiVersions ->
  # SaslHandshake -> SaslAuthenticate), so a listener that answers those three
  # requests is enough to exercise the flow and, more importantly, the deadline.
  #
  # PLAIN is used because it needs a single round trip; the "PLAIN requires TLS"
  # rule lives one layer up in `VersionSupport.validate_config/2` and is not
  # exercised here (these tests call `KafkaEx.Auth.SASL` directly).
  use ExUnit.Case, async: false

  @moduletag :capture_log

  import KafkaEx.TestHelpers, only: [get_free_port: 1]

  alias KafkaEx.Auth.Config
  alias KafkaEx.Auth.SASL
  alias KafkaEx.Network.Socket

  setup do
    on_exit(fn -> Application.delete_env(:kafka_ex, :auth_timeout) end)
    :ok
  end

  defp plain_config do
    Config.new(%{mechanism: :plain, username: "user", password: "pass"})
  end

  describe "authenticate/2 against a broker that answers" do
    test "returns :ok for a successful PLAIN exchange" do
      port = get_free_port(3110)
      start_broker(port, :accept)

      assert :ok == SASL.authenticate(connect(port), plain_config(), 2_000)
    end

    test "returns the broker's auth failure instead of :ok" do
      port = get_free_port(3120)
      start_broker(port, :reject)

      assert {:error, {:auth_failed, :sasl_authentication_failed}} ==
               SASL.authenticate(connect(port), plain_config(), 2_000)
    end

    test "returns :ok with the default deadline when the broker is fast" do
      port = get_free_port(3130)
      start_broker(port, :accept)

      # authenticate/2 resolves the deadline from Config.auth_timeout/0
      assert :ok == SASL.authenticate(connect(port), plain_config())
    end
  end

  describe "authenticate_with_api_versions/3" do
    test "returns the ApiVersions the broker advertised" do
      port = get_free_port(3170)
      start_broker(port, :accept)

      # The fake broker advertises handshake v0, authenticate v0-v1 and itself.
      assert {:ok, %{18 => {0, 0}, 17 => {0, 0}, 36 => {0, 1}}} =
               SASL.authenticate_with_api_versions(connect(port), plain_config(), 2_000)
    end

    test "returns the error instead of versions when the exchange fails" do
      port = get_free_port(3180)
      start_broker(port, :reject)

      assert {:error, {:auth_failed, :sasl_authentication_failed}} ==
               SASL.authenticate_with_api_versions(connect(port), plain_config(), 2_000)
    end
  end

  describe "authenticate/2 deadline" do
    test "times out instead of blocking forever when the broker never answers" do
      port = get_free_port(3140)
      hold_connections(port)
      Application.put_env(:kafka_ex, :auth_timeout, 150)

      {elapsed_us, result} = :timer.tc(fn -> SASL.authenticate(connect(port), plain_config()) end)

      assert result == {:error, :timeout}
      assert elapsed_us >= 140_000, "returned before the deadline elapsed (#{elapsed_us} us)"
      assert elapsed_us < 2_000_000, "did not honour the deadline (#{elapsed_us} us)"
    end

    test "does not put a request on the wire once the deadline has already elapsed" do
      port = get_free_port(3150)
      listener = probe_listener(port)

      assert {:error, :timeout} == SASL.authenticate(connect(port), plain_config(), 0)
      assert_receive {:recv, {:error, :timeout}}, 1_000

      :gen_tcp.close(listener)
    end

    test "accepts :infinity to disable the bound" do
      port = get_free_port(3160)
      start_broker(port, :accept)

      assert :ok == SASL.authenticate(connect(port), plain_config(), :infinity)
    end

    test "rejects a timeout that is neither a non-negative integer nor :infinity" do
      assert_raise ArgumentError, ~r/non-negative timeout/, fn ->
        SASL.authenticate(%Socket{}, plain_config(), :soon)
      end
    end
  end

  # ---- helpers ----

  defp connect(port) do
    {:ok, socket} =
      Socket.create(~c"localhost", port, [:binary, {:packet, 4}, {:active, false}], false, 1_000)

    socket
  end

  # Minimal Kafka broker for the SASL exchange. `mode` decides whether the
  # SaslAuthenticate response succeeds or is rejected with
  # SASL_AUTHENTICATION_FAILED (58).
  defp start_broker(port, mode) do
    {:ok, listener} = :gen_tcp.listen(port, listen_options())
    server = spawn(fn -> serve(listener, mode) end)
    on_exit(fn -> stop_server(server, listener) end)
    listener
  end

  defp serve(listener, mode) do
    case :gen_tcp.accept(listener) do
      {:ok, conn} -> handle_requests(conn, mode)
      {:error, _} -> :ok
    end
  end

  defp handle_requests(conn, mode) do
    case :gen_tcp.recv(conn, 0, 5_000) do
      # non-flexible request header: api_key, api_version, correlation_id, ...
      {:ok, <<api_key::16, _api_version::16, corr::32, _rest::binary>>} ->
        :ok = :gen_tcp.send(conn, response(api_key, corr, mode))
        handle_requests(conn, mode)

      _closed ->
        :ok
    end
  end

  # ApiVersions v0: advertise SASL_HANDSHAKE v0 and SASL_AUTHENTICATE v1 so the
  # flow picks handshake v0 and authenticate v1.
  defp response(18, corr, _mode) do
    <<corr::32, 0::16, 3::32, 18::16, 0::16, 0::16, 17::16, 0::16, 0::16, 36::16, 0::16, 1::16>>
  end

  # SaslHandshake v0: error_code only, no mechanism list.
  defp response(17, corr, _mode), do: <<corr::32, 0::16>>

  # SaslAuthenticate v1: error_code, error_message, auth_bytes.
  defp response(36, corr, :accept), do: <<corr::32, 0::16, -1::16-signed, 0::32>>
  defp response(36, corr, :reject), do: <<corr::32, 58::16, -1::16-signed, -1::32-signed>>

  # Accepts the connection and never answers, holding it open like a stalled
  # auth proxy would.
  defp hold_connections(port) do
    {:ok, listener} = :gen_tcp.listen(port, listen_options())
    server = spawn(fn -> hold(listener, []) end)
    on_exit(fn -> stop_server(server, listener) end)
    listener
  end

  defp hold(listener, conns) do
    case :gen_tcp.accept(listener) do
      {:ok, conn} -> hold(listener, [conn | conns])
      {:error, _} -> :ok
    end
  end

  # Reports what the "broker" received, so a test can assert that nothing was
  # written to the socket.
  defp probe_listener(port) do
    {:ok, listener} = :gen_tcp.listen(port, listen_options())
    test_pid = self()

    spawn(fn ->
      case :gen_tcp.accept(listener) do
        {:ok, conn} -> send(test_pid, {:recv, :gen_tcp.recv(conn, 0, 500)})
        {:error, reason} -> send(test_pid, {:recv, {:accept, reason}})
      end
    end)

    listener
  end

  defp stop_server(pid, listener) do
    Process.exit(pid, :kill)
    :gen_tcp.close(listener)
  end

  defp listen_options do
    [:binary, {:active, false}, {:reuseaddr, true}, {:packet, 4}]
  end
end
