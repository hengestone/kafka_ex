defmodule KafkaEx.Client.BootstrapConnectTest do
  # NOT async: mutates the global :kafka_ex env (:auth_timeout) and starts
  # clients that own real sockets.
  #
  # These tests talk to hand-rolled "brokers" over real TCP instead of a Kafka
  # cluster: they only exercise the connection bootstrap — how many sockets are
  # opened and in what order the very first requests go out — so a listener that
  # answers ApiVersions/SaslHandshake/SaslAuthenticate/Metadata is enough.
  use ExUnit.Case, async: false

  @moduletag :capture_log

  import KafkaEx.TestHelpers, only: [get_free_port: 1]

  alias KafkaEx.Auth.Config
  alias KafkaEx.Client

  # ApiVersions, SaslHandshake, SaslAuthenticate and Metadata.
  @api_versions_key 18
  @handshake_key 17
  @authenticate_key 36
  @metadata_key 3

  setup do
    on_exit(fn ->
      Application.delete_env(:kafka_ex, :auth_timeout)
      Application.delete_env(:kafka_ex, :sleep_for_reconnect)
    end)

    :ok
  end

  describe "init/1 bootstrap connections" do
    test "negotiates ApiVersions once per connection, not once more in the client" do
      port = get_free_port(3210)
      start_sasl_broker(port, self())

      {:ok, client} = start_client([{"localhost", port}])

      requests_by_connection =
        collect_requests()
        |> Enum.group_by(fn {connection, _api_key} -> connection end, fn {_connection, api_key} -> api_key end)

      assert requests_by_connection != %{}

      # SASL asks for ApiVersions because it needs the limits to pick the
      # handshake/authenticate versions; the client reuses that answer, so no
      # connection may send ApiVersions twice.
      for {_connection, api_keys} <- requests_by_connection do
        assert Enum.count(api_keys, &(&1 == @api_versions_key)) == 1,
               "ApiVersions was negotiated more than once on one connection: #{inspect(api_keys)}"
      end

      # The bootstrap connection talks SASL and then goes straight to Metadata.
      assert [@api_versions_key, @handshake_key, @authenticate_key, @metadata_key] in Map.values(requests_by_connection)

      # ... and what SASL negotiated is what the client uses.
      assert %{@api_versions_key => {0, 0}, @metadata_key => {0, 0}} = :sys.get_state(client).api_versions

      stop_client(client)
    end

    test "opens the bootstrap sockets concurrently" do
      Application.put_env(:kafka_ex, :auth_timeout, 300)
      # `check_brokers_sockets!/1` sleeps for this long before giving up; keep it
      # out of the measurement (the deadline is what is being timed).
      Application.put_env(:kafka_ex, :sleep_for_reconnect, 0)

      stalled_ports = for offset <- [0, 10, 20], do: start_stalled_broker(get_free_port(3220 + offset))

      {elapsed_us, result} = :timer.tc(fn -> start_client(Enum.map(stalled_ports, &{"localhost", &1})) end)

      # Every broker is stalled, so init fails either way; what matters is the
      # time: connecting them one after the other would need at least
      # 3 x 300ms of SASL deadline.
      assert {:error, _reason} = result
      assert elapsed_us < 600_000, "bootstrap took #{elapsed_us} us, i.e. the connects were serialised"
    end

    test "starts when only some of the bootstrap brokers answer" do
      Application.put_env(:kafka_ex, :auth_timeout, 300)

      stalled_port = start_stalled_broker(get_free_port(3260))
      good_port = get_free_port(3270)
      start_sasl_broker(good_port, self())

      {:ok, client} = start_client([{"localhost", stalled_port}, {"localhost", good_port}])

      assert %{@api_versions_key => {0, 0}} = :sys.get_state(client).api_versions

      stop_client(client)
    end

    test "closes the sockets it already opened when a connect crashes" do
      Application.put_env(:kafka_ex, :auth_timeout, 2_000)

      # The slow broker answers its SASL handshake late, so the fast one has
      # surely handed its socket to `init/1` by the time the other connect
      # raises. A task linked to `init/1` would kill it before the failure could
      # be handled; that socket would then only be closed as a side effect of
      # the port owner dying.
      fast_port = get_free_port(3280)
      start_sasl_broker(fast_port, self())
      slow_port = get_free_port(3290)
      start_sasl_broker(slow_port, self(), handshake_delay_ms: 300)

      record_connection_closes()

      calls = :counters.new(1, [:atomics])

      # No lifetime, so nothing is cached and every connection calls the
      # provider: the fast connection gets the token, the slow one raises.
      provider = fn ->
        :counters.add(calls, 1, 1)

        if :counters.get(calls, 1) == 1 do
          {:ok, "bootstrap-token"}
        else
          raise "identity provider exploded"
        end
      end

      config = Config.new(%{mechanism: :oauthbearer, mechanism_opts: %{token_provider: provider}})

      uris = [{"localhost", fast_port}, {"localhost", slow_port}]

      assert {:error, {%RuntimeError{message: "identity provider exploded"}, _stacktrace}} =
               GenServer.start(Client, [[uris: uris, use_ssl: false, auth: config, consumer_group: "kafka_ex"], nil])

      # The surviving connection was closed deliberately, with the reason a
      # failed bootstrap reports, instead of being left to the runtime.
      assert_receive {:connection_closed, %{reason: :init_error, port: ^fast_port}}, 1_000
    end
  end

  # ---- helpers ----

  defp oauthbearer_config do
    Config.new(%{mechanism: :oauthbearer, mechanism_opts: %{token_provider: fn -> {:ok, "test-token"} end}})
  end

  defp start_client(uris) do
    # `GenServer.start/2` rather than `Client.start_link/2`: one test expects
    # init to fail, and a linked crash would take the test process with it.
    GenServer.start(Client, [[uris: uris, use_ssl: false, auth: oauthbearer_config(), consumer_group: "kafka_ex"], nil])
  end

  defp stop_client(client) do
    GenServer.stop(client, :normal, 5_000)
  catch
    # Already gone.
    :exit, _reason -> :ok
  end

  defp collect_requests, do: collect_requests([])

  defp collect_requests(acc) do
    receive do
      {:request, connection, api_key} -> collect_requests([{connection, api_key} | acc])
    after
      300 -> Enum.reverse(acc)
    end
  end

  # A broker that speaks just enough of the protocol to get a client through
  # init: SASL (OAUTHBEARER over plaintext) and a Metadata answer that points
  # back at itself, so no second connection is needed.
  #
  # `:handshake_delay_ms` holds the SASL handshake answer back, which is how a
  # test can keep one connection busy while another one fails.
  defp start_sasl_broker(port, test_pid, opts \\ []) do
    {:ok, listener} = :gen_tcp.listen(port, [:binary, {:active, false}, {:reuseaddr, true}, {:packet, 4}])
    delay_ms = Keyword.get(opts, :handshake_delay_ms, 0)

    acceptor = spawn(fn -> accept(listener, port, test_pid, delay_ms) end)
    on_exit(fn -> stop_listener(acceptor, listener) end)

    port
  end

  # Accepts the connection and never answers: a stalled auth proxy.
  defp start_stalled_broker(port) do
    {:ok, listener} = :gen_tcp.listen(port, [:binary, {:active, false}, {:reuseaddr, true}, {:packet, 4}])

    acceptor = spawn(fn -> hold(listener, []) end)
    on_exit(fn -> stop_listener(acceptor, listener) end)

    port
  end

  defp stop_listener(pid, listener) do
    Process.exit(pid, :kill)
    :gen_tcp.close(listener)
  end

  defp accept(listener, port, test_pid, delay_ms) do
    case :gen_tcp.accept(listener) do
      {:ok, conn} ->
        spawn(fn -> serve(conn, port, test_pid, delay_ms) end)
        accept(listener, port, test_pid, delay_ms)

      {:error, _reason} ->
        :ok
    end
  end

  defp hold(listener, conns) do
    case :gen_tcp.accept(listener) do
      {:ok, conn} -> hold(listener, [conn | conns])
      {:error, _reason} -> :ok
    end
  end

  defp serve(conn, port, test_pid, delay_ms) do
    case :gen_tcp.recv(conn, 0, 5_000) do
      {:ok, <<api_key::16, _api_version::16, corr::32, _rest::binary>>} ->
        send(test_pid, {:request, conn, api_key})
        delay(api_key, delay_ms)
        :ok = :gen_tcp.send(conn, respond(api_key, corr, port))
        serve(conn, port, test_pid, delay_ms)

      _closed ->
        :ok
    end
  end

  defp delay(@handshake_key, delay_ms) when delay_ms > 0, do: Process.sleep(delay_ms)
  defp delay(_api_key, _delay_ms), do: :ok

  # Connection closes are only reported through telemetry, which is how a test
  # can tell a deliberate close from the runtime closing a dead process' ports.
  defp record_connection_closes do
    test_pid = self()

    :telemetry.attach(
      "bootstrap-connect-test",
      [:kafka_ex, :connection, :close],
      fn _event, _measurements, metadata, _config -> send(test_pid, {:connection_closed, metadata}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("bootstrap-connect-test") end)
  end

  # ApiVersions v0: advertise the four APIs this broker implements.
  defp respond(@api_versions_key, corr, _port) do
    <<corr::32, 0::16, 4::32, @api_versions_key::16, 0::16, 0::16, @handshake_key::16, 0::16, 0::16,
      @authenticate_key::16, 0::16, 1::16, @metadata_key::16, 0::16, 0::16>>
  end

  # SaslHandshake v0: error_code only, no mechanism list.
  defp respond(@handshake_key, corr, _port), do: <<corr::32, 0::16>>

  # SaslAuthenticate v1: error_code, error_message, auth_bytes.
  defp respond(@authenticate_key, corr, _port), do: <<corr::32, 0::16, -1::16-signed, 0::32>>

  # Metadata v0: one broker (this one), no topics.
  defp respond(@metadata_key, corr, port) do
    host = "localhost"

    <<corr::32, 1::32, 1::32, byte_size(host)::16, host::binary, port::32, 0::32>>
  end
end
