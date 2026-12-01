defmodule KafkaEx.Auth.TokenCacheTest do
  # NOT async: the cache is a global ETS table and some tests mutate the global
  # :kafka_ex env (:auth_timeout, :oauth_token_cache).
  use ExUnit.Case, async: false

  alias KafkaEx.Auth.Config
  alias KafkaEx.Auth.TokenCache

  setup do
    on_exit(fn ->
      Application.delete_env(:kafka_ex, :auth_timeout)
      Application.delete_env(:kafka_ex, :oauth_token_cache)
    end)

    :ok
  end

  describe "fetch/2" do
    test "caches a token that carries a lifetime" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "cached-token", 60_000}) end)

      assert {:ok, "cached-token"} = TokenCache.fetch(config, provider(config))
      assert {:ok, "cached-token"} = TokenCache.fetch(config, provider(config))

      assert counter_value(counter) == 1
    end

    test "does not cache a token without a lifetime" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "ephemeral-token"}) end)

      assert {:ok, "ephemeral-token"} = TokenCache.fetch(config, provider(config))
      assert {:ok, "ephemeral-token"} = TokenCache.fetch(config, provider(config))

      assert counter_value(counter) == 2
    end

    test "refetches once the entry expired" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "short-lived-token", 100}) end)

      assert {:ok, "short-lived-token"} = TokenCache.fetch(config, provider(config))
      # 100ms lifetime minus the 10% skew, so the entry is gone well before this.
      Process.sleep(150)

      assert {:ok, "short-lived-token"} = TokenCache.fetch(config, provider(config))
      assert counter_value(counter) == 2
    end

    test "does not cache errors" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:error, :idp_unavailable}) end)

      assert {:error, :idp_unavailable} = TokenCache.fetch(config, provider(config))
      assert {:error, :idp_unavailable} = TokenCache.fetch(config, provider(config))

      assert counter_value(counter) == 2
    end

    test "shares a failed fill with the connections that waited for it" do
      counter = counter()
      test_pid = self()

      config =
        oauthbearer(fn ->
          # Hold the fill open until every waiter is queued behind it.
          send(test_pid, {:filling, self()})

          receive do
            :fail -> counted(counter, {:error, :idp_unavailable})
          after
            5_000 -> {:error, :filler_stuck}
          end
        end)

      filler = Task.async(fn -> TokenCache.fetch(config, provider(config)) end)
      assert_receive {:filling, filler_pid}, 1_000

      waiters = for _ <- 1..3, do: Task.async(fn -> TokenCache.fetch(config, provider(config)) end)
      Process.sleep(100)
      send(filler_pid, :fail)

      assert {:error, :idp_unavailable} = Task.await(filler, 2_000)

      # Each waiter reports the failure it was waiting for instead of calling the
      # provider again: with a stalled identity provider the brokers would
      # otherwise spend one `:auth_timeout` each, one after the other.
      assert Enum.map(waiters, &Task.await(&1, 2_000)) ==
               List.duplicate({:error, :idp_unavailable}, 3)

      assert counter_value(counter) == 1
    end

    test "a new attempt after a failed fill calls the provider again" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:error, :idp_unavailable}) end)

      assert {:error, :idp_unavailable} = TokenCache.fetch(config, provider(config))
      assert {:error, :idp_unavailable} = TokenCache.fetch(config, provider(config))

      # The shared failure must not turn into a cooldown for whoever tries next.
      assert counter_value(counter) == 2
    end

    test "shares one entry between brokers of a cluster" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "cluster-token", 60_000}) end)

      assert {:ok, "cluster-token"} = TokenCache.fetch(config, provider(config))

      # NetworkClient adds the target broker before authenticating; that must not
      # fork the cache entry.
      other_broker = %{
        config
        | mechanism_opts: Map.merge(config.mechanism_opts, %{broker_host: "broker-2", broker_port: 9093})
      }

      assert {:ok, "cluster-token"} = TokenCache.fetch(other_broker, provider(other_broker))
      assert counter_value(counter) == 1
    end

    test "a burst of connections costs one provider call" do
      counter = counter()

      config =
        oauthbearer(fn ->
          # Slow enough that the other callers are certainly waiting on the lock.
          Process.sleep(60)
          counted(counter, {:ok, "burst-token", 60_000})
        end)

      results =
        1..5
        |> Enum.map(fn _ -> Task.async(fn -> TokenCache.fetch(config, provider(config)) end) end)
        |> Enum.map(&Task.await/1)

      assert results == List.duplicate({:ok, "burst-token"}, 5)
      assert counter_value(counter) == 1
    end

    test "a burst of connections without a lifetime still returns every token" do
      counter = counter()

      config =
        oauthbearer(fn ->
          Process.sleep(20)
          counted(counter, {:ok, "ephemeral-token"})
        end)

      results =
        1..5
        |> Enum.map(fn _ -> Task.async(fn -> TokenCache.fetch(config, provider(config)) end) end)
        |> Enum.map(&Task.await/1)

      assert results == List.duplicate({:ok, "ephemeral-token"}, 5)
      assert counter_value(counter) == 5
    end

    test "returns {:error, :timeout} instead of waiting past :auth_timeout" do
      Application.put_env(:kafka_ex, :auth_timeout, 200)
      test_pid = self()

      config =
        oauthbearer(fn ->
          # Hold the fill open until the test releases it.
          send(test_pid, {:filling, self()})

          receive do
            :release -> {:ok, "slow-token", 60_000}
          after
            5_000 -> {:error, :filler_stuck}
          end
        end)

      filler = Task.async(fn -> TokenCache.fetch(config, provider(config)) end)
      assert_receive {:filling, filler_pid}, 1_000

      waiter = Task.async(fn -> TokenCache.fetch(config, provider(config)) end)

      assert {:error, :timeout} = Task.await(waiter, 2_000)
      assert Process.alive?(filler_pid)

      send(filler_pid, :release)
      assert {:ok, "slow-token"} = Task.await(filler, 2_000)

      # The filler still published its token, so the next caller is served from
      # the cache.
      assert {:ok, "slow-token"} = TokenCache.fetch(config, provider(config))
    end

    test "recovers when the process filling the cache is killed" do
      # A killed filler cannot release its marker; without the owner liveness
      # check the next caller would wait out its whole deadline.
      Application.put_env(:kafka_ex, :auth_timeout, 5_000)
      test_pid = self()
      calls = counter()

      config =
        oauthbearer(fn ->
          if counter_value(calls) == 0 do
            :counters.add(calls, 1, 1)
            send(test_pid, {:filling, self()})

            receive do
              :never -> {:ok, "abandoned-token", 60_000}
            end
          else
            {:ok, "recovered-token", 60_000}
          end
        end)

      filler = spawn(fn -> TokenCache.fetch(config, provider(config)) end)
      assert_receive {:filling, ^filler}, 1_000
      Process.exit(filler, :kill)

      {elapsed_us, result} = :timer.tc(fn -> TokenCache.fetch(config, provider(config)) end)

      assert result == {:ok, "recovered-token"}
      assert elapsed_us < 1_000_000, "waited #{elapsed_us} us on an abandoned fill"
    end

    test "calls the provider directly when the cache is disabled" do
      Application.put_env(:kafka_ex, :oauth_token_cache, false)
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "unshared-token", 60_000}) end)

      assert {:ok, "unshared-token"} = TokenCache.fetch(config, provider(config))
      assert {:ok, "unshared-token"} = TokenCache.fetch(config, provider(config))

      assert counter_value(counter) == 2
    end
  end

  describe "invalidate/1" do
    test "forces the next fetch to call the provider again" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "revoked-token", 60_000}) end)

      assert {:ok, "revoked-token"} = TokenCache.fetch(config, provider(config))
      assert :ok = TokenCache.invalidate(config)
      assert {:ok, "revoked-token"} = TokenCache.fetch(config, provider(config))

      assert counter_value(counter) == 2
    end

    test "is a no-op when nothing was cached" do
      config = oauthbearer(fn -> {:ok, "token", 60_000} end)

      assert :ok = TokenCache.invalidate(config)
    end
  end

  describe "invalidate_token/2" do
    test "drops the token the broker rejected" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "rejected-token", 60_000}) end)

      assert {:ok, "rejected-token"} = TokenCache.fetch(config, provider(config))

      enriched = %{
        config
        | mechanism_opts: Map.merge(config.mechanism_opts, %{broker_host: "broker-1", broker_port: 9092})
      }

      assert :ok = TokenCache.invalidate_token(enriched, "rejected-token")

      assert {:ok, "rejected-token"} = TokenCache.fetch(config, provider(config))
      assert counter_value(counter) == 2
    end

    test "keeps a replacement another connection already fetched" do
      counter = counter()
      config = oauthbearer(fn -> counted(counter, {:ok, "fresh-token", 60_000}) end)

      assert {:ok, "fresh-token"} = TokenCache.fetch(config, provider(config))

      # A second broker rejects the token that was revoked a moment ago, after a
      # third connection has already cached its replacement.
      assert :ok = TokenCache.invalidate_token(config, "revoked-token")

      assert {:ok, "fresh-token"} = TokenCache.fetch(config, provider(config))
      assert counter_value(counter) == 1
    end

    test "is a no-op when nothing is cached" do
      config = oauthbearer(fn -> {:ok, "token", 60_000} end)

      assert :ok = TokenCache.invalidate_token(config, "token")
    end

    test "ignores mechanisms that do not cache tokens" do
      config = Config.new(%{mechanism: :plain, username: "user", password: "pass"})

      assert :ok = TokenCache.invalidate_token(config, "token")
    end
  end

  describe "cache key" do
    test "stores a digest of the config, never the config itself" do
      config =
        Config.new(%{
          mechanism: :oauthbearer,
          mechanism_opts: %{
            token_provider: fn -> {:ok, "digest-token", 60_000} end,
            client_secret: "super-secret-client-secret"
          }
        })

      assert {:ok, "digest-token"} = TokenCache.fetch(config, provider(config))

      # The table is readable from every process in the VM: whatever it holds
      # must not be a credential, and the token is the only payload in it.
      dumped = :ets.tab2list(TokenCache) |> :erlang.term_to_binary()
      assert dumped =~ "digest-token"
      refute dumped =~ "super-secret-client-secret"
      refute dumped =~ "token_provider"
    end
  end

  # ---- helpers ----

  # Each `fn` below is a distinct call site, so every test gets its own cache key.
  defp oauthbearer(provider) do
    Config.new(%{mechanism: :oauthbearer, mechanism_opts: %{token_provider: provider}})
  end

  defp provider(%Config{mechanism_opts: %{token_provider: provider}}), do: provider

  defp counter, do: :counters.new(1, [:atomics])

  defp counted(counter, result) do
    :counters.add(counter, 1, 1)
    result
  end

  defp counter_value(counter), do: :counters.get(counter, 1)
end
