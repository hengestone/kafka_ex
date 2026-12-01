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

    * Cached for `expires_in_ms` minus a 10% skew (at most 30 s): a stale token is never sent.
    * Concurrent misses share one provider call, bounded by `auth_timeout` (`{:error, :timeout}`).
    * A failed fill reports its error to the callers waiting on it, not one call each.
    * A broker rejection drops the token it used, so a revoked token costs one connect.
    * Only the rejected token is dropped; a replacement cached meanwhile serves the retries.
    * Configs for the same provider share an entry; per-broker options are not part of the key.
    * The key is a SHA-256 digest of the config: credentials in `mechanism_opts` are never stored.
    * Caching can be turned off with `config :kafka_ex, oauth_token_cache: false`.

  The cache lives in the process started lazily under `KafkaEx.Supervisor`, so
  it is only available while the `:kafka_ex` application is running; without it
  (or when ETS is gone) `fetch/2` simply calls the provider.

  The table holds tokens and expiry markers only, keyed by digests (SEC-DAT-1.00).
  """

  use GenServer

  require Logger

  alias KafkaEx.Auth.Config

  @table __MODULE__

  # A token is not used for the last 10% of its lifetime (capped at 30s) to absorb clock skew.
  @skew_ratio 10
  @max_skew_ms 30_000

  # How often a waiter re-checks the cache while another process fills it.
  @poll_interval_ms 10

  # How long an untimestamped provider is remembered, so callers do not queue behind it.
  @no_cache_ttl_ms 5_000

  # Marker expiry when `:auth_timeout` is `:infinity` and cannot bound a fill.
  @default_lock_ttl_ms 60_000

  # Slack past `:auth_timeout` before a fill's marker counts as abandoned.
  @stale_lock_grace_ms 5_000

  # How long a failed fill's error is shared with the callers that waited for it.
  @failure_share_ms 1_000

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
  Drops the cached token if it is the one the broker rejected.

  A rejection is the one auth failure a fresh token can fix, and only the token
  this connection presented may be dropped: the first broker to reject a revoked
  token may already have been overtaken by a connection that cached a new one.
  """
  @spec invalidate_token(Config.t(), String.t()) :: :ok
  def invalidate_token(%Config{mechanism: :oauthbearer} = config, rejected_token)
      when is_binary(rejected_token) do
    if table?() and cached_token(config) == rejected_token do
      Logger.debug("Discarding the OAUTHBEARER token the broker rejected")
      safe_delete(key(config))
    end

    :ok
  end

  def invalidate_token(_config, _rejected_token), do: :ok

  # ---------- Owner process ----------

  @doc false
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl true
  def init(_opts) do
    # Public so readers hit it directly; keys are digests, so no config or secret is stored.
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
      # No table (app not started, or the owner died): behave like a cache-less client.
      not table?() ->
        normalize(provider.())

      acquire(config) ->
        # This fill supersedes any failure an earlier one reported.
        safe_delete({:failure, key(config)})

        try do
          store(config, provider.())
        after
          release(config)
        end

      no_cache_recently?(config) ->
        # Nothing to wait for, so keep the callers concurrent instead of queuing them.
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

      lock_held?(config) ->
        if abandoned_lock?(config) do
          # The filler died: drop its marker, which would otherwise block every fill.
          safe_delete({:lock, key(config)})
          fill(config, provider, deadline)
        else
          poll(config, provider, deadline)
        end

      true ->
        # Either the fill we waited for failed, or it ended without publishing a token.
        case shared_failure(config) do
          nil -> fill(config, provider, deadline)
          error -> error
        end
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
        # `cache_ttl/1` is at least 1 ms for any lifetime accepted here, so this always caches.
        safe_insert({key(config), token, now_ms() + cache_ttl(expires_in_ms)})
        safe_delete({:no_cache, key(config)})
        {:ok, token}

      {:ok, token, _expires_in_ms} ->
        mark_not_cacheable(config)
        {:ok, token}

      {:ok, token} ->
        mark_not_cacheable(config)
        {:ok, token}

      other ->
        case normalize(other) do
          {:error, _reason} = error -> share_failure(config, error)
          ok -> ok
        end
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

  defp cached_token(config) do
    case lookup(config) do
      {:ok, token} -> token
      :miss -> nil
    end
  end

  # SHA-256 of the config, per-broker options dropped: no credential ever reaches the table.
  defp key(%Config{} = config) do
    opts = Map.drop(config.mechanism_opts || %{}, [:broker_host, :broker_port])
    :crypto.hash(:sha256, :erlang.term_to_binary(%{config | mechanism_opts: opts}))
  end

  # ---------- Single-flight lock ----------

  # The lock is a table entry: the filler owns it while its provider call runs.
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

  # A fill may take as long as its SASL exchange, plus slack so it never races a waiter.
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

  # ---------- Shared failures ----------

  # A failed fill is shared briefly, so its waiters report the same error instead of retrying.
  defp share_failure(config, {:error, _reason} = error) do
    safe_insert({{:failure, key(config)}, error, now_ms() + @failure_share_ms})
    error
  end

  defp shared_failure(config) do
    case lookup_entry({:failure, key(config)}) do
      {_key, {:error, _reason} = error, expires_at} ->
        if expires_at > now_ms() do
          error
        else
          safe_delete({:failure, key(config)})
          nil
        end

      nil ->
        nil
    end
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

  # The cache is optional: with no owner running, callers fall back to the provider.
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
      # No application supervisor (custom tree or shutdown), so run unlinked; the cache is optional.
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

  # Monotonic: a wall-clock step must not drop every token or keep an expired one.
  defp now_ms, do: System.monotonic_time(:millisecond)

  # A provider may answer with a lifetime; callers only ever want the token.
  defp normalize({:ok, token, _expires_in_ms}), do: {:ok, token}
  defp normalize(result), do: result
end
