defmodule KafkaEx.Consumer.GenConsumerClientStartTest do
  @moduledoc """
  A GenConsumer that starts its own client does so after `init/1`, so a slow
  client start does not hold the consumer supervisor, which runs each child's
  start in turn.
  """
  use ExUnit.Case
  use Mimic

  import ExUnit.CaptureLog
  import KafkaEx.TestSupport.ProcessHelpers

  alias KafkaEx.Client
  alias KafkaEx.Consumer.GenConsumer
  alias KafkaEx.Consumer.GenConsumer.Supervisor, as: GenConsumerSupervisor
  alias KafkaEx.Test.MockClient

  @client_start_ms 400

  defmodule TestConsumer do
    use KafkaEx.Consumer.GenConsumer
    def handle_message_set(_messages, state), do: {:async_commit, state}
  end

  # Global mode: the client starts in the consumer process, not the test process.
  setup :set_mimic_global

  # Each consumer owns (and on terminate stops) its client, so every start gets its own mock.
  defp stub_slow_client_start do
    test_pid = self()

    stub(Client, :start_link, fn opts, :no_name ->
      send(test_pid, {:client_starting, hd(Keyword.fetch!(opts, :initial_topics)), System.monotonic_time(:millisecond)})
      Process.sleep(@client_start_ms)

      MockClient.start_link(%{
        offset_fetch: {:ok, [%{partition_offsets: [%{offset: 0, error_code: :no_error}]}]},
        fetch: {:ok, %KafkaEx.Messages.Fetch{topic: "t", partition: 0, records: [], last_offset: 0}},
        offset_commit: {:ok, []}
      })
    end)
  end

  defp elapsed_ms(fun) do
    started = System.monotonic_time(:millisecond)
    result = fun.()
    {System.monotonic_time(:millisecond) - started, result}
  end

  test "start_link returns before the client has started" do
    stub_slow_client_start()

    {elapsed, {:ok, pid}} =
      elapsed_ms(fn -> GenServer.start_link(GenConsumer, {TestConsumer, "g", "t", 0, []}) end)

    assert elapsed < @client_start_ms
    assert_receive {:client_starting, "t", _}, 1_000
    assert Process.alive?(pid)

    Process.unlink(pid)
    stop_safely(pid)
  end

  test "partitions started through one supervisor start their clients concurrently" do
    stub_slow_client_start()

    {:ok, sup} =
      GenConsumerSupervisor.start_link(%{
        gen_consumer_module: GenConsumer,
        consumer_module: TestConsumer,
        group_name: "g",
        assignments: [],
        opts: []
      })

    Process.unlink(sup)
    on_exit(fn -> stop_safely(sup) end)

    topics = ["a", "b", "c", "d"]

    {elapsed, results} =
      elapsed_ms(fn ->
        topics
        |> Task.async_stream(&GenConsumerSupervisor.start_partition(sup, {&1, 0}), max_concurrency: 4)
        |> Enum.map(fn {:ok, result} -> result end)
      end)

    assert Enum.all?(results, &match?({:ok, _pid}, &1))
    assert elapsed < @client_start_ms

    starts = for topic <- topics, do: assert_receive({:client_starting, ^topic, at}, 1_000) && at
    assert Enum.max(starts) - Enum.min(starts) < @client_start_ms
  end

  test "a failed client start stops the consumer with a reason the group manager restarts" do
    stub(Client, :start_link, fn _opts, :no_name -> {:error, :econnrefused} end)

    log =
      capture_log(fn ->
        {:ok, pid} = GenServer.start(GenConsumer, {TestConsumer, "g", "t", 0, []})
        ref = Process.monitor(pid)
        assert_receive {:DOWN, ^ref, :process, ^pid, {:client_start_failed, :econnrefused}}, 1_000
      end)

    assert log =~ "Unable to start the client for t/0 (g): :econnrefused"
  end
end
