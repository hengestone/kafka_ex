defmodule KafkaEx.Consumer.GenConsumerFetchOptionsTest do
  @moduledoc """
  `handle_message_set/2` may return `{commit_mode, state, fetch_options}`. The
  options are merged into the consumer's `:fetch_options` and apply from the
  next fetch on; a two-element result leaves them as they are.

  Driven through the real consume loop against a client that serves a fixed
  log, wrapping `KafkaEx.Test.MockClient` so every fetch is recorded.
  """
  use ExUnit.Case, async: false

  import KafkaEx.TestSupport.ProcessHelpers

  alias KafkaEx.Consumer.GenConsumer
  alias KafkaEx.Messages.Fetch
  alias KafkaEx.Messages.Fetch.Record
  alias KafkaEx.Test.MockClient

  # Answers each call with the next entry of `responses`: nil is a two-element
  # result, a keyword list is the third element. Without entries it commits.
  defmodule ScriptedConsumer do
    use KafkaEx.Consumer.GenConsumer

    def init(_topic, _partition, %{test_pid: _} = args) do
      {:ok, Map.merge(%{mode: :sync_commit, responses: []}, args)}
    end

    def handle_message_set(records, %{responses: responses} = state) do
      send(state.test_pid, {:chunk, self(), Enum.map(records, & &1.offset)})

      {response, rest} =
        case responses do
          [response | rest] -> {response, rest}
          [] -> {nil, []}
        end

      state = %{state | responses: rest}

      if response, do: {state.mode, state, response}, else: {state.mode, state}
    end
  end

  # A broker log of `count` records (offsets 0..count-1). A fetch returns every
  # record at or after the requested offset.
  defmodule LogClient do
    use GenServer

    def start_link({count, responses}), do: GenServer.start_link(__MODULE__, {count, responses})

    def init({count, responses}) do
      {:ok, mock} = MockClient.start_link(responses)
      {:ok, %{mock: mock, count: count}}
    end

    def handle_call({:fetch, _topic, _partition, offset, _opts} = msg, _from, %{mock: mock, count: count} = state) do
      {:ok, _} = GenServer.call(mock, msg)
      records = for o <- offset..(count - 1)//1, do: %Record{offset: o, value: "v#{o}"}
      {:reply, {:ok, %Fetch{topic: "t", partition: 0, records: records}}, state}
    end

    def handle_call(msg, _from, %{mock: mock} = state), do: {:reply, GenServer.call(mock, msg), state}
  end

  @base_responses %{
    offset_fetch: {:ok, [%{partition_offsets: [%{offset: 0, error_code: :no_error}]}]},
    offset_commit: {:ok, []}
  }

  @initial_options [max_bytes: 10_000, max_wait_time: 50]

  defp start_client(count) do
    {:ok, client} = LogClient.start_link({count, @base_responses})
    Process.unlink(client)
    on_exit(fn -> stop_safely(client) end)
    client
  end

  defp start_consumer(client, args) do
    opts = [
      client: client,
      max_records: 2,
      fetch_options: @initial_options,
      extra_consumer_args: Map.merge(%{test_pid: self()}, args)
    ]

    {:ok, pid} = GenServer.start_link(GenConsumer, {ScriptedConsumer, "g", "t", 0, opts})
    Process.unlink(pid)
    on_exit(fn -> stop_safely(pid) end)
    pid
  end

  defp fetches(client), do: for({:fetch, "t", 0, offset, opts} <- MockClient.get_calls(client), do: {offset, opts})

  defp wait_until(fun, deadline \\ nil) do
    deadline = deadline || System.monotonic_time(:millisecond) + 2_000

    cond do
      fun.() ->
        :ok

      System.monotonic_time(:millisecond) > deadline ->
        flunk("condition not met in time")

      true ->
        Process.sleep(5)
        wait_until(fun, deadline)
    end
  end

  defp wait_for_fetch_at(client, offset), do: wait_until(fn -> Enum.any?(fetches(client), &(elem(&1, 0) == offset)) end)

  test "a third element changes the options of the next fetch and keeps the other options" do
    client = start_client(4)
    pid = start_consumer(client, %{responses: [nil, [max_bytes: 4_096]]})

    assert_receive {:chunk, ^pid, [0, 1]}, 2_000
    assert_receive {:chunk, ^pid, [2, 3]}, 2_000
    wait_for_fetch_at(client, 4)

    assert [{0, first}, {4, second} | _] = fetches(client)
    assert {first[:max_bytes], first[:max_wait_time]} == {10_000, 50}
    assert {second[:max_bytes], second[:max_wait_time]} == {4_096, 50}
  end

  test "a two-element result leaves the options as they are" do
    client = start_client(4)
    pid = start_consumer(client, %{responses: [nil, nil]})

    assert_receive {:chunk, ^pid, [2, 3]}, 2_000
    wait_for_fetch_at(client, 4)

    assert Enum.all?(fetches(client), fn {_offset, opts} -> opts[:max_bytes] == 10_000 end)
  end

  test "the options of a later call replace those of an earlier one" do
    client = start_client(6)
    pid = start_consumer(client, %{responses: [[max_bytes: 4_096], [max_bytes: 8_192], nil]})

    assert_receive {:chunk, ^pid, [4, 5]}, 2_000
    wait_for_fetch_at(client, 6)

    assert [{0, _}, {6, last} | _] = fetches(client)
    assert last[:max_bytes] == 8_192
  end

  test "the third element works with :async_commit" do
    client = start_client(4)
    pid = start_consumer(client, %{mode: :async_commit, responses: [nil, [max_bytes: 2_048]]})

    assert_receive {:chunk, ^pid, [2, 3]}, 2_000
    wait_for_fetch_at(client, 4)

    assert [{0, _}, {4, second} | _] = fetches(client)
    assert second[:max_bytes] == 2_048
  end
end
