defmodule KafkaEx.Auth.SASL.OAuthBearerTest do
  use ExUnit.Case, async: true

  alias KafkaEx.Auth.SASL.OAuthBearer
  alias KafkaEx.Auth.Config

  describe "mechanism_name/1" do
    test "returns OAUTHBEARER" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, "token"} end}
        })

      assert OAuthBearer.mechanism_name(config) == "OAUTHBEARER"
    end
  end

  describe "token telemetry" do
    setup do
      test_pid = self()
      id = "oauthbearer-token-#{inspect(make_ref())}"

      # Tests run async: only forward events emitted by this test's process.
      handler = fn event, measurements, metadata, _ ->
        if self() == test_pid, do: send(test_pid, {:event, event, measurements, metadata})
      end

      :telemetry.attach_many(id, [[:kafka_ex, :auth, :token, :start], [:kafka_ex, :auth, :token, :stop]], handler, nil)
      on_exit(fn -> :telemetry.detach(id) end)
    end

    test "wraps the token_provider call in a span without the token" do
      config = Config.new(%{mechanism: :oauthbearer, mechanism_opts: %{token_provider: fn -> {:ok, "jwt"} end}})

      assert :ok = OAuthBearer.authenticate(config, fn _msg -> {:ok, nil} end)

      assert_receive {:event, [:kafka_ex, :auth, :token, :start], _, %{mechanism: "OAUTHBEARER"}}
      assert_receive {:event, [:kafka_ex, :auth, :token, :stop], %{duration: _}, metadata}
      assert Map.delete(metadata, :telemetry_span_context) == %{mechanism: "OAUTHBEARER", result: :ok}
    end

    test "reports a provider error on the stop event" do
      config =
        Config.new(%{mechanism: :oauthbearer, mechanism_opts: %{token_provider: fn -> {:error, :timeout} end}})

      assert {:error, :timeout} = OAuthBearer.authenticate(config, fn _msg -> {:ok, nil} end)
      assert_receive {:event, [:kafka_ex, :auth, :token, :stop], _, %{result: :error, error: :timeout}}
    end
  end

  describe "authenticate/2" do
    test "returns error when token_provider returns error" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:error, :token_expired} end}
        })

      send_fun = fn _msg -> {:ok, nil} end

      assert {:error, :token_expired} = OAuthBearer.authenticate(config, send_fun)
    end

    test "returns error for invalid token (empty string)" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, ""} end}
        })

      send_fun = fn _msg -> {:ok, nil} end

      assert {:error, :invalid_token} = OAuthBearer.authenticate(config, send_fun)
    end

    test "sends token in RFC 7628 format" do
      token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.test"

      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, token} end}
        })

      send_fun = fn msg ->
        send(self(), {:auth_message, msg})
        {:ok, nil}
      end

      assert :ok = OAuthBearer.authenticate(config, send_fun)

      assert_receive {:auth_message, message}
      assert String.starts_with?(message, "n,,\x01auth=Bearer ")
      assert String.contains?(message, token)
      assert String.ends_with?(message, "\x01\x01")
    end

    test "includes extensions in message when provided" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{
            token_provider: fn -> {:ok, "test-token"} end,
            extensions: %{"traceId" => "abc123", "tenantId" => "tenant1"}
          }
        })

      send_fun = fn msg ->
        send(self(), {:auth_message, msg})
        {:ok, nil}
      end

      assert :ok = OAuthBearer.authenticate(config, send_fun)

      assert_receive {:auth_message, message}
      assert String.contains?(message, "\x01traceId=abc123")
      assert String.contains?(message, "\x01tenantId=tenant1")
    end

    test "succeeds when the broker answers with an empty server message" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, "test-token"} end}
        })

      send_fun = fn msg ->
        send(self(), {:auth_message, msg})
        {:ok, ""}
      end

      assert :ok = OAuthBearer.authenticate(config, send_fun)
      assert_receive {:auth_message, _initial_response}
      refute_receive {:auth_message, _}
    end

    test "acknowledges an RFC 7628 error challenge and returns token_rejected" do
      challenge = ~s({"status":"invalid_token"})

      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, "test-token"} end}
        })

      send_fun = fn msg ->
        send(self(), {:auth_message, msg})

        case msg do
          <<0x01>> -> {:error, {:auth_failed, :sasl_authentication_failed}}
          _initial_response -> {:ok, challenge}
        end
      end

      assert {:error, {:auth_failed, :token_rejected, ^challenge}} =
               OAuthBearer.authenticate(config, send_fun)

      assert_receive {:auth_message, "n,,\x01auth=Bearer test-token\x01\x01"}
      assert_receive {:auth_message, <<0x01>>}
    end

    test "returns token_rejected when the broker accepts the error challenge acknowledgement" do
      challenge = ~s({"status":"invalid_token"})

      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, "test-token"} end}
        })

      send_fun = fn
        <<0x01>> -> {:ok, nil}
        _initial_response -> {:ok, challenge}
      end

      assert {:error, {:auth_failed, :token_rejected, ^challenge}} =
               OAuthBearer.authenticate(config, send_fun)
    end

    test "returns error when send_fun fails" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{token_provider: fn -> {:ok, "test-token"} end}
        })

      send_fun = fn _msg -> {:error, :connection_closed} end

      assert {:error, :connection_closed} = OAuthBearer.authenticate(config, send_fun)
    end
  end
end
