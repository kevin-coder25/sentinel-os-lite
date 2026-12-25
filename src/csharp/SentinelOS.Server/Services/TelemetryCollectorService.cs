using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Threading.Channels;
using SentinelOS.Server.Models;
using SentinelOS.Server.Native;

namespace SentinelOS.Server.Services;

public sealed class TelemetryCollectorService : BackgroundService
{
    private readonly SentinelCoreNative _native;
    private readonly PythonEngineClient _python;
    private readonly object _stateLock = new();
    private readonly Queue<TelemetryTickSummary> _history = new();
    private readonly ConcurrentDictionary<Guid, Channel<string>> _subscribers = new();
    private readonly HashSet<string> _syncedWatches = new(StringComparer.Ordinal);

    private string _latestSnapshotJson = "{\"processes\":[],\"process_count\":0,\"zombie_count\":0,\"total_cpu_percent\":0,\"mem_used_percent\":0}";
    private string _latestLiveHwJson = "{\"gpu_max_percent\":0,\"gpus\":[],\"net_rx_kbps\":0,\"net_tx_kbps\":0,\"net_interfaces\":[]}";
    private int _latestOpenAlerts;
    private int _latestFimWatchCount;
    private double _lastCollectMs;

    public TelemetryCollectorService(SentinelCoreNative native, PythonEngineClient python)
    {
        _native = native;
        _python = python;
    }

    public string GetLatestSnapshotJson()
    {
        lock (_stateLock)
        {
            return _latestSnapshotJson;
        }
    }

    public IReadOnlyList<TelemetryTickSummary> GetHistory()
    {
        lock (_stateLock)
        {
            return _history.ToArray();
        }
    }

    public object GetStatusSummary()
    {
        using var self = Process.GetCurrentProcess();
        lock (_stateLock)
        {
            return new
            {
                open_alerts = _latestOpenAlerts,
                fim_watch_count = _latestFimWatchCount,
                last_collect_ms = Math.Round(_lastCollectMs, 2),
                server_rss_mb = Math.Round(self.WorkingSet64 / (1024.0 * 1024.0), 2),
                history = _history.ToArray()
            };
        }
    }

    public (string SnapshotJson, string LiveHwJson, TelemetryTickSummary[] History, int OpenAlerts, int FimWatchCount, double CollectMs, double ServerRssMb) GetDesktopFrameData()
    {
        using var self = Process.GetCurrentProcess();
        double rssMb = Math.Round(self.WorkingSet64 / (1024.0 * 1024.0), 2);
        lock (_stateLock)
        {
            return (
                _latestSnapshotJson,
                _latestLiveHwJson,
                _history.ToArray(),
                _latestOpenAlerts,
                _latestFimWatchCount,
                Math.Round(_lastCollectMs, 2),
                rssMb
            );
        }
    }

    public (Guid Id, ChannelReader<string> Reader) Subscribe()
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(8)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });
        _subscribers[id] = channel;
        return (id, channel.Reader);
    }

    public void Unsubscribe(Guid id)
    {
        if (_subscribers.TryRemove(id, out var channel))
        {
            channel.Writer.TryComplete();
        }
    }

    public void SyncWatchAdded(string canonicalPath)
    {
        lock (_syncedWatches)
        {
            if (_syncedWatches.Add(canonicalPath))
            {
                _native.AddFimWatch(canonicalPath);
            }
        }
    }

    public void SyncWatchRemoved(string canonicalPath)
    {
        lock (_syncedWatches)
        {
            if (_syncedWatches.Remove(canonicalPath))
            {
                _native.RemoveFimWatch(canonicalPath);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await SyncInitialWatchesAsync(stoppingToken);
        // Warm up initial CPU sample so first emitted frame has accurate CPU%.
        _ = _native.CollectSnapshotJson();

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        int tick = 0;

        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            tick++;
            var sw = Stopwatch.StartNew();
            try
            {
                var snapJson = _native.CollectSnapshotJson();
                var fimEventsJson = _native.PollFimEventsJson();

                using var snapDoc = JsonDocument.Parse(snapJson);
                using var fimDoc = JsonDocument.Parse(fimEventsJson);

                var snapRoot = snapDoc.RootElement;
                var fimEventsEl = fimDoc.RootElement.TryGetProperty("events", out var evProp) ? evProp : default;

                int openAlerts = _latestOpenAlerts;
                int fimCount = _latestFimWatchCount;
                double gpuMaxPct = 0.0;
                double netRxKbps = 0.0;
                double netTxKbps = 0.0;
                string liveHwJson = _latestLiveHwJson;
                JsonElement emittedAlerts = default;

                try
                {
                    var ingestRes = await _python.CallAsync(
                        "ingest_telemetry",
                        new
                        {
                            snapshot = snapRoot,
                            fim_events = fimEventsEl,
                            persist_metric = true
                        },
                        stoppingToken);

                    if (ingestRes.ValueKind == JsonValueKind.Object)
                    {
                        if (ingestRes.TryGetProperty("open_alerts", out var oa))
                            openAlerts = oa.GetInt32();
                        if (ingestRes.TryGetProperty("fim_watch_count", out var fc))
                            fimCount = fc.GetInt32();
                        if (ingestRes.TryGetProperty("emitted_alerts", out var ea))
                            emittedAlerts = ea.Clone();
                        if (ingestRes.TryGetProperty("live_hw", out var lhw) && lhw.ValueKind == JsonValueKind.Object)
                        {
                            liveHwJson = lhw.GetRawText();
                            if (lhw.TryGetProperty("gpu_max_percent", out var gp))
                                gpuMaxPct = gp.GetDouble();
                            if (lhw.TryGetProperty("net_rx_kbps", out var nrx))
                                netRxKbps = nrx.GetDouble();
                            if (lhw.TryGetProperty("net_tx_kbps", out var ntx))
                                netTxKbps = ntx.GetDouble();
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[Telemetry] Python IPC warning: {ex.Message}");
                }

                if (tick % 10 == 0)
                {
                    await SyncInitialWatchesAsync(stoppingToken);
                }

                sw.Stop();

                long memUsedKb = snapRoot.TryGetProperty("mem_used_kb", out var mu) ? mu.GetInt64() : 0;
                long memTotalKb = snapRoot.TryGetProperty("mem_total_kb", out var mt) ? mt.GetInt64() : 0;

                var summary = new TelemetryTickSummary
                {
                    TimestampEpochMs = snapRoot.TryGetProperty("timestamp_epoch_ms", out var ts) ? ts.GetInt64() : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    TotalCpuPercent = snapRoot.TryGetProperty("total_cpu_percent", out var cpu) ? cpu.GetDouble() : 0.0,
                    MemUsedPercent = snapRoot.TryGetProperty("mem_used_percent", out var mp) ? mp.GetDouble() : 0.0,
                    MemUsedKb = memUsedKb,
                    MemTotalKb = memTotalKb,
                    MemUsedGb = Math.Round(memUsedKb / (1024.0 * 1024.0), 2),
                    MemTotalGb = Math.Round(memTotalKb / (1024.0 * 1024.0), 2),
                    DiskUsedPercent = snapRoot.TryGetProperty("disk_used_percent", out var dp) ? dp.GetDouble() : 0.0,
                    DiskUsedGb = snapRoot.TryGetProperty("disk_used_gb", out var dug) ? dug.GetDouble() : 0.0,
                    DiskTotalGb = snapRoot.TryGetProperty("disk_total_gb", out var dtg) ? dtg.GetDouble() : 0.0,
                    DiskAvailGb = snapRoot.TryGetProperty("disk_avail_gb", out var dag) ? dag.GetDouble() : 0.0,
                    DiskReadKbps = snapRoot.TryGetProperty("disk_read_kbps", out var drk) ? drk.GetDouble() : 0.0,
                    DiskWriteKbps = snapRoot.TryGetProperty("disk_write_kbps", out var dwk) ? dwk.GetDouble() : 0.0,
                    DiskPrimaryMount = snapRoot.TryGetProperty("disk_primary_mount", out var dpm) ? (dpm.GetString() ?? "/") : "/",
                    GpuUsagePercent = Math.Round(gpuMaxPct, 1),
                    NetRxKbps = Math.Round(netRxKbps, 1),
                    NetTxKbps = Math.Round(netTxKbps, 1),
                    ProcessCount = snapRoot.TryGetProperty("process_count", out var pc) ? pc.GetInt32() : 0,
                    ZombieCount = snapRoot.TryGetProperty("zombie_count", out var zc) ? zc.GetInt32() : 0,
                    OpenAlerts = openAlerts,
                    FimWatchCount = fimCount
                };

                TelemetryTickSummary[] historyArr;
                lock (_stateLock)
                {
                    _latestSnapshotJson = snapJson;
                    _latestLiveHwJson = liveHwJson;
                    _latestOpenAlerts = openAlerts;
                    _latestFimWatchCount = fimCount;
                    _lastCollectMs = sw.Elapsed.TotalMilliseconds;
                    _history.Enqueue(summary);
                    while (_history.Count > 60)
                    {
                        _history.Dequeue();
                    }
                    historyArr = _history.ToArray();
                }

                var framePayload = JsonSerializer.Serialize(new
                {
                    type = "telemetry",
                    summary,
                    collect_ms = Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    snapshot = snapRoot,
                    new_alerts = emittedAlerts.ValueKind == JsonValueKind.Array ? emittedAlerts : JsonDocument.Parse("[]").RootElement,
                    history = historyArr
                });

                foreach (var kv in _subscribers)
                {
                    kv.Value.Writer.TryWrite(framePayload);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[Telemetry] Loop error: {ex.Message}");
            }
        }
    }

    private async Task SyncInitialWatchesAsync(CancellationToken ct)
    {
        try
        {
            var res = await _python.CallAsync("fim_list", new { }, ct);
            if (res.ValueKind == JsonValueKind.Object &&
                res.TryGetProperty("baselines", out var baselines) &&
                baselines.ValueKind == JsonValueKind.Array)
            {
                var desired = new HashSet<string>(StringComparer.Ordinal);
                foreach (var item in baselines.EnumerateArray())
                {
                    if (item.TryGetProperty("path", out var p))
                    {
                        var path = p.GetString();
                        if (!string.IsNullOrEmpty(path))
                        {
                            desired.Add(path);
                        }
                    }
                }

                lock (_syncedWatches)
                {
                    foreach (var p in desired)
                    {
                        if (_syncedWatches.Add(p))
                        {
                            _native.AddFimWatch(p);
                        }
                    }
                    foreach (var old in _syncedWatches.Where(x => !desired.Contains(x)).ToList())
                    {
                        _syncedWatches.Remove(old);
                        _native.RemoveFimWatch(old);
                    }
                }
            }
        }
        catch
        {
            // Python IPC may still be starting up; will retry on next periodic sync.
        }
    }
}
