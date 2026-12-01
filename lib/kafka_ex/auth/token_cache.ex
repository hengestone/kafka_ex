defmodule KafkaEx.Auth.TokenCache do
  @moduledoc """
  Shares OAUTHBEARER access tokens between connections.

  `KafkaEx.Auth.SASL.OAuthBearer` calls its `token_provider` once per
  connection, so a client that talks to N brokers asks the identity provider N
  times — and every reconnect asks again. A provider that knows how long its
  token lives can have it reused instead:

      KafkaEx.Auth.Config.new(%{
        mechanism: :oauthbearer,
        mechanism_opts: %{
          token_provider: fn ->
            # ... call your IdP ...
            {:ok, jwt, 3_600_000}   # third element: lifetime in milliseconds
          end
        }
      })

  Providers that return `{:ok, token}` keep the previous behaviour: the token is
  used for that connection only and never cached.

  ## Behaviour

    * An entry is dropped `expires_in_ms` after it was fetched, minus a safety
      skew — 10% of the lifetime, capped at 30s — so a token that is about to
      expire is never put on the wire.
    * Concurrent callers that miss the cache wait for the in-flight fetch
      instead of calling the provider themselves, so N connections cost one
      identity-provider round trip. The wait is bounded by
      `KafkaEx.Config.auth_timeout/0` (`{:error, :timeout}` when it runs out).
    * A cached token is dropped when a broker rejects the exchange
      (`{:auth_failed, ...}`), so a revoked token costs one failed connect
      instead of staying poisoned until it expires.
    * Caching can be turned off with `config :kafka_ex, oauth_token_cache: false`.
    * Configs that describe the same provider share an entry: the per-broker
      `:broker_host`/`:broker_port` options that `NetworkClient` adds before
      connecting are not part of the cache key.

  The cache lives in the process started lazily under `KafkaEx.Supervisor`, so
  it is only available while the `:kafka_ex` application is running; without it
  (or when ETS is gone) `fetch/2` simply calls the provider.
  """

  use GenServer

  require Logger

  alias KafkaEx.Auth.Config

  @table __MODULE__

  # A token is not used for the last 10% of its lifetime (capped at 30s), so
  # clock skew between us and the broker cannot make us present a stale token.
  @skew_ratio 10
  @max_skew_ms 30_000

  # How often a waiter re-checks the cache while another process fills it.
  @poll_interval_ms 10

  # How long a provider that did not timestamp its token is remembered as
  # "not cacheable", so later callers do not queue behind each other for a
  # token that will not be cached anyway.
  @no_cache_ttl_ms 5_000

  # Fallback expiry for an in-flight marker, used when `:auth_timeout` is
  # `:infinity` and therefore cannot bound it.
  @default_lock_ttl_ms 60_000

  # How long past `:auth_timeout` a fill may still hold its marker before other
  # callers assume it died and take over.
  @stale_lock_grace_ms 5_000

  @type provider_result ::
          {:ok, String.t()}
          | {:ok, String.t(), non_neg_integer()}
          | {:error, term()}

  # ---------- Public API ----------

  @doc """
  Returns a token for `config`, calling `provider` only when the cache has none.

  `provider` is called at most once per concurrent burst of misses and its
  result is cached when it carries a lifetime (see the module docs).
  """
  @spec fetch(Config.t(), (-> provider_result())) :: {:ok, String.t()} | {:error, term()}
  def fetch(%Config{} = config, provider) when is_function(provider, 0) do
    if enabled?() and ensure_started() do
      do_fetch(config, provider, deadline())
    else
      normalize(provider.())
    end
  end

  @doc """
  Drops the token cached for `config`, if any.
  """
  @spec invalidate(Config.t()) :: :ok
  def invalidate(%Config{} = config) do
    if table?(), do: :ets.delete(@table, key(config))
    :ok
  end

  @doc """
  Drops the cached token when `reason` says the broker rejected it.

  Called by the network layer on a failed SASL exchange: a broker-side rejection
  is the one failure a fresh token may fix, and keeping the rejected token
  cached would make every reconnect fail until it expires.
  """
  @spec invalidate_on_rejection(Config.t() | nil, term()) :: :ok
  def invalidate_on_rejection(%Config{mechanism: :oauthbearer} = config, reason)
      when is_tuple(reason) and elem(reason, 0) == :auth_failed do
    case lookup(config) do
      {:ok, _token} ->
        Logger.debug("Discarding cached OAUTHBEARER token after #{inspect(reason)}")
        invalidate(config)

      :miss ->
        :ok
    end
  end

  def invalidate_on_rejection(_config, _reason), do: :ok

  # ---------- Owner process ----------

  @doc false
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl true
  def init(_opts) do
    # The table is public: readers hit it directly, and fills coordinate through
    # the lock entries instead of going through this process.
    :ets.new(@table, [:named_table, :public, :set, read_concurrency: true, write_concurrency: true])
    {:ok, nil}
  rescue
    # Another owner already created it; the cache works either way.
    ArgumentError -> {:ok, nil}
  end

  # ---------- Fetching ----------

  defp do_fetch(config, provider, deadline) do
    case lookup(config) do
      {:ok, token} -> {:ok, token}
      :miss -> fill(config, provider, deadline)
    end
  end

  defp fill(config, provider, deadline) do
    cond do
      # No table (application not started, or the owner just died): behave
      # exactly like the cache-less client.
      not table?() ->
        normalize(provider.())

      acquire(config) ->
        try do
          store(config, provider.())
        after
          release(config)
        end

      no_cache_recently?(config) ->
        # The last fill produced a token the provider did not timestamp, so
        # there is nothing to wait for. Calling the provider keeps a burst of
        # connections concurrent instead of serialising them behind the lock.
        normalize(provider.())

      true ->
        wait(config, provider, deadline)
    end
  end

  defp wait(config, provider, deadline) do
    case lookup(config) do
      {:ok, token} -> {:ok, token}
      :miss -> await_fill(config, provider, deadline)
    end
  end

  defp await_fill(config, provider, deadline) do
    cond do
      not table?() ->
        normalize(provider.())

      not lock_held?(config) ->
        # The filler finished without publishing a token (provider error):
        # try again ourselves.
        fill(config, provider, deadline)

      abandoned_lock?(config) ->
        # The filler died. Its marker would otherwise block every later
        # fill, so drop it and take over.
        safe_delete({:lock, key(config)})
        fill(config, provider, deadline)

      true ->
        poll(config, provider, deadline)
    end
  end

  defp poll(config, provider, deadline) do
    case remaining(deadline) do
      0 ->
        {:error, :timeout}

      left ->
        Process.sleep(wait_interval(left))
        wait(config, provider, deadline)
    end
  end

  defp store(config, result) do
    case result do
      {:ok, token, expires_in_ms} when is_integer(expires_in_ms) and expires_in_ms > 0 ->
        case cache_ttl(expires_in_ms) do
          0 ->
            mark_not_cacheable(config)

          ttl ->
            safe_insert({key(config), token, now_ms() + ttl})
            safe_delete({:no_cache, key(config)})
        end

        {:ok, token}

      {:ok, _token} = result ->
        mark_not_cacheable(config)
        result

      other ->
        normalize(other)
    end
  end

  # ---------- Cache entries ----------

  defp lookup(config) do
    case lookup_entry(key(config)) do
      {_key, token, expires_at} ->
        if expires_at > now_ms() do
          {:ok, token}
        else
          # Lazily evict what we just looked at instead of running a sweeper.
          safe_delete(key(config))
          :miss
        end

      nil ->
        :miss
    end
  end

  defp cache_ttl(expires_in_ms), do: expires_in_ms - skew(expires_in_ms)

  # Never keep a token for the last 10% of its lifetime, capped at 30s.
  defp skew(expires_in_ms), do: min(div(expires_in_ms, @skew_ratio), @max_skew_ms)

  # `NetworkClient` enriches the config with the target broker before
  # authenticating, so the key must not depend on it: every broker of a cluster
  # authenticates with the same provider and must share the token.
  defp key(%Config{} = config) do
    %{config | mechanism_opts: Map.drop(config.mechanism_opts || %{}, [:broker_host, :broker_port])}
  end

  # ---------- Single-flight lock ----------

  # The lock is a table entry rather than a process: the filler owns it for the
  # duration of its provider call, and a waiter treats it as abandoned when the
  # owner is gone or the entry is older than a fill may take.
  defp acquire(config) do
    :ets.insert_new(@table, {{:lock, key(config)}, lock_expiry(), self()})
  rescue
    ArgumentError -> false
  end

  defp release(config), do: safe_delete({:lock, key(config)})

  defp lock_held?(config), do: table?() and :ets.member(@table, {:lock, key(config)})

  defp abandoned_lock?(config) do
    case lookup_entry({:lock, key(config)}) do
      {_key, expires_at, owner} -> expires_at <= now_ms() or not Process.alive?(owner)
      nil -> false
    end
  end

  # A fill is bounded by the same deadline as the SASL exchange it belongs to,
  # plus a grace period so a waiter hitting its own deadline first reports
  # `{:error, :timeout}` instead of racing a lock that is only *just* stale.
  defp lock_expiry do
    case KafkaEx.Config.auth_timeout() do
      :infinity -> now_ms() + @default_lock_ttl_ms
      timeout -> now_ms() + timeout + @stale_lock_grace_ms
    end
  end

  # ---------- Providers that do not timestamp their token ----------

  defp no_cache_recently?(config) do
    case lookup_entry({:no_cache, key(config)}) do
      {_key, expires_at} -> expires_at > now_ms()
      nil -> false
    end
  end

  defp mark_not_cacheable(config) do
    safe_insert({{:no_cache, key(config)}, now_ms() + @no_cache_ttl_ms})
    :ok
  end

  # ---------- ETS helpers ----------

  defp table?, do: :ets.whereis(@table) != :undefined

  defp lookup_entry(ets_key) do
    case :ets.lookup(@table, ets_key) do
      [entry] -> entry
      [] -> nil
    end
  rescue
    # The owner died between the check and the read.
    ArgumentError -> nil
  end

  defp safe_insert(entry) do
    :ets.insert(@table, entry)
  rescue
    ArgumentError -> false
  end

  defp safe_delete(ets_key) do
    :ets.delete(@table, ets_key)
  rescue
    ArgumentError -> true
  end

  # The cache is optional: the owner is started on first use, and callers fall
  # back to the provider when no owner can be started (e.g. the library is used
  # without its application running).
  defp ensure_started do
    if table?() do
      true
    else
      case start_owner() do
        :ok -> table?()
        :error -> false
      end
    end
  end

  defp start_owner do
    with :error <- start_under_application_supervisor() do
      # `KafkaEx.Supervisor` is not running (custom supervision tree, shutting
      # down, or a test that stopped it). The cache is a pure optimisation, so
      # run it unlinked rather than make authentication depend on it; should it
      # die, the next fetch starts a new one.
      start_unlinked()
    end
  end

  defp start_under_application_supervisor do
    case KafkaEx.Supervisor.start_child(__MODULE__, []) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
      _other -> :error
    end
  catch
    _kind, _reason -> :error
  end

  defp start_unlinked do
    case GenServer.start(__MODULE__, [], name: __MODULE__) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
      _other -> :error
    end
  end

  defp enabled?, do: KafkaEx.Config.oauth_token_cache?()

  # ---------- Time ----------

  defp deadline do
    case KafkaEx.Config.auth_timeout() do
      :infinity -> :infinity
      timeout -> System.monotonic_time(:millisecond) + timeout
    end
  end

  defp remaining(:infinity), do: :infinity

  defp remaining(deadline) do
    case deadline - System.monotonic_time(:millisecond) do
      left when left > 0 -> left
      _ -> 0
    end
  end

  defp wait_interval(:infinity), do: @poll_interval_ms
  defp wait_interval(left), do: min(left, @poll_interval_ms)

  defp now_ms, do: System.system_time(:millisecond)

  # A provider may answer with a lifetime; callers only ever want the token.
  defp normalize({:ok, token, _expires_in_ms}), do: {:ok, token}
  defp normalize(result), do: result
end
