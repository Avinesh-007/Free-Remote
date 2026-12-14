using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FreeRemote.Windows.Input;

namespace FreeRemote.Windows.DeskPilot;

/// <summary>
/// Central Windows execution-endpoint router for Stream 6 (DPCR).
/// Coordinates journal durability, deduplication, sequence validation, capability dispatch,
/// semantic delta state, visual fallback, reconciliation, and cancellation.
/// Strictly contains zero AI planning logic.
/// </summary>
public sealed class DeskPilotService : IDisposable
{
    private readonly DeskPilotIpcClient? _ipcClient;
    private readonly ExecutionJournal _journal;
    private readonly DeskPilotCapabilityRegistry _registry;
    private readonly Tier1NativeExecutor _tier1;
    private readonly Tier2UiaExecutor _tier2;
    private readonly Tier3VisualExecutor _tier3;
    private readonly InputInjectionService _inputService;

    private readonly ConcurrentDictionary<uint, ulong> _lastSequenceBySession = new();
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _inFlightCts = new();
    private ulong _outboundSeq = 1;
    private long _commandsExecuted;
    private long _duplicatesPrevented;

    public long CommandsExecuted => Interlocked.Read(ref _commandsExecuted);
    public long DuplicatesPrevented => Interlocked.Read(ref _duplicatesPrevented);
    public ExecutionJournal Journal => _journal;
    public Tier1NativeExecutor Tier1 => _tier1;
    public Tier2UiaExecutor Tier2 => _tier2;
    public Tier3VisualExecutor Tier3 => _tier3;

    public event Action<string>? OnLog;
    public event Action<string, string>? OnCommandActivity;

    public DeskPilotService(
        DeskPilotIpcClient? ipcClient,
        InputInjectionService inputService,
        ExecutionJournal? journal = null,
        IEnumerable<string>? customAllowedRoots = null,
        Func<IReadOnlyList<UiaNodeSnapshot>>? customUiaProvider = null)
    {
        _ipcClient = ipcClient;
        _inputService = inputService;
        _journal = journal ?? new ExecutionJournal();
        _registry = new DeskPilotCapabilityRegistry();
        _tier1 = new Tier1NativeExecutor(inputService, customAllowedRoots);
        _tier2 = new Tier2UiaExecutor(inputService, customUiaProvider);
        _tier3 = new Tier3VisualExecutor(inputService);

        int recovered = _journal.RecoverAmbiguousInFlightCommands();
        if (recovered > 0)
        {
            OnLog?.Invoke($"[DESKPILOT:RECOVERY] Marked {recovered} interrupted command(s) as UNKNOWN_OUTCOME for reconciliation.");
        }

        if (_ipcClient != null)
        {
            _ipcClient.OnPacketReceived += (hdr, json) => _ = HandleIpcPacketAsync(hdr, json);
            _ipcClient.OnConnected += () =>
            {
                lock (_lastSequenceBySession)
                {
                    _lastSequenceBySession.Clear();
                }
                _ = PushCapabilityRegistrationAsync(0);
            };
        }
    }

    public async Task<byte[]> ProcessPacketDirectAsync(DeskPilotProtocol.DpcrHeader hdr, string jsonPayload)
    {
        var responses = await ProcessIncomingAsync(hdr, jsonPayload);
        return responses[^1];
    }

    private async Task HandleIpcPacketAsync(DeskPilotProtocol.DpcrHeader hdr, string jsonPayload)
    {
        try
        {
            var responses = await ProcessIncomingAsync(hdr, jsonPayload);
            if (_ipcClient != null)
            {
                foreach (byte[] pkt in responses)
                {
                    await _ipcClient.SendPacketAsync(pkt);
                }
            }
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[DESKPILOT:ERROR] Unhandled packet processing error: {ex.Message}");
        }
    }

    public async Task<List<byte[]>> ProcessIncomingAsync(DeskPilotProtocol.DpcrHeader hdr, string jsonPayload)
    {
        var outPackets = new List<byte[]>();

        // Enforce monotonic per-session sequence tracking (allow ping/reconcile/query regardless or check sequence > last)
        if (hdr.Sequence == 0)
        {
            outPackets.Add(BuildError(hdr.SessionTag, "INVALID_SEQUENCE", "DPCR sequence must be >= 1"));
            return outPackets;
        }

        lock (_lastSequenceBySession)
        {
            if (_lastSequenceBySession.TryGetValue(hdr.SessionTag, out ulong lastSeq) && hdr.Sequence <= lastSeq)
            {
                outPackets.Add(BuildError(hdr.SessionTag, "REPLAY_DETECTED", $"Non-monotonic sequence {hdr.Sequence} <= {lastSeq}"));
                return outPackets;
            }
            _lastSequenceBySession[hdr.SessionTag] = hdr.Sequence;
        }

        using JsonDocument doc = JsonDocument.Parse(jsonPayload);
        JsonElement root = doc.RootElement;

        switch (hdr.MessageType)
        {
            case DeskPilotProtocol.MsgType.CapabilityQuery:
                outPackets.Add(SerializeResponse(
                    DeskPilotProtocol.MsgType.CapabilityRegister,
                    hdr.SessionTag,
                    _registry.BuildRegistrationPayload(_tier1, _tier2, _inputService.IsRemoteControlAllowed)));
                break;

            case DeskPilotProtocol.MsgType.HeartbeatPing:
                outPackets.Add(SerializeResponse(
                    DeskPilotProtocol.MsgType.HeartbeatPong,
                    hdr.SessionTag,
                    new
                    {
                        clientSentMs = root.TryGetProperty("tsMs", out var tsEl) && tsEl.TryGetInt64(out long ts) ? ts : 0L,
                        hostUtcMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        stateVersion = _tier2.CurrentStateVersion
                    }));
                break;

            case DeskPilotProtocol.MsgType.StateSnapshotReq:
                ulong sinceVer = root.TryGetProperty("sinceVersion", out var sv) && sv.TryGetUInt64(out ulong v) ? v : 0UL;
                object delta = _tier2.ComputeDeltaPayload(sinceVer);
                outPackets.Add(SerializeResponse(DeskPilotProtocol.MsgType.StateDelta, hdr.SessionTag, delta));
                break;

            case DeskPilotProtocol.MsgType.VisualFallbackReq:
                JsonElement vArgs = root.TryGetProperty("args", out var va) ? va : root;
                TierExecutionResult visRes = _tier3.Execute("visual.capture_region", vArgs);
                outPackets.Add(SerializeResponse(
                    DeskPilotProtocol.MsgType.VisualFallbackResp,
                    hdr.SessionTag,
                    new
                    {
                        commandId = GetOptionalString(root, "cid") ?? GetOptionalString(root, "commandId") ?? string.Empty,
                        success = visRes.Success,
                        stateVersion = _tier2.CurrentStateVersion,
                        data = visRes.OutputJson,
                        errorCode = visRes.ErrorCode,
                        errorMessage = visRes.ErrorMessage
                    }));
                break;

            case DeskPilotProtocol.MsgType.ReconcileReq:
                string reqSessionId = GetOptionalString(root, "sid") ?? GetOptionalString(root, "sessionId") ?? "*";
                var cmds = _journal.GetSessionCommands(reqSessionId, 64);
                outPackets.Add(SerializeResponse(
                    DeskPilotProtocol.MsgType.ReconcileResp,
                    hdr.SessionTag,
                    new
                    {
                        sessionId = reqSessionId,
                        highestSeq = _journal.GetHighestSequence(reqSessionId),
                        stateVersion = _tier2.CurrentStateVersion,
                        commands = cmds
                    }));
                break;

            case DeskPilotProtocol.MsgType.CommandCancel:
                string cancelCid = GetOptionalString(root, "cid") ?? GetOptionalString(root, "commandId") ?? string.Empty;
                string reason = GetOptionalString(root, "reason") ?? "Cancelled by Android orchestrator";
                if (_inFlightCts.TryGetValue(cancelCid, out var cts))
                    cts.Cancel();
                bool cancelled = _journal.TryCancelCommand(cancelCid, reason);
                outPackets.Add(SerializeResponse(
                    DeskPilotProtocol.MsgType.CommandAck,
                    hdr.SessionTag,
                    new { commandId = cancelCid, status = cancelled ? "CANCELLED" : "FAILED", reason }));
                break;

            case DeskPilotProtocol.MsgType.CommandRequest:
                await ExecuteCommandRequestAsync(hdr, root, outPackets);
                break;

            default:
                outPackets.Add(BuildError(hdr.SessionTag, "UNEXPECTED_MSG_TYPE", $"Unexpected message type: {hdr.MessageType}"));
                break;
        }

        return outPackets;
    }

    private async Task ExecuteCommandRequestAsync(DeskPilotProtocol.DpcrHeader hdr, JsonElement root, List<byte[]> outPackets)
    {
        string sessionId = GetOptionalString(root, "sid") ?? GetOptionalString(root, "sessionId") ?? "default";
        string taskId = GetOptionalString(root, "tid") ?? GetOptionalString(root, "taskId") ?? "unknown";
        string commandId = GetOptionalString(root, "cid") ?? GetOptionalString(root, "commandId") ?? string.Empty;
        string operation = GetOptionalString(root, "op") ?? GetOptionalString(root, "operation") ?? string.Empty;
        string risk = GetOptionalString(root, "risk") ?? GetOptionalString(root, "riskLevel") ?? "MEDIUM";
        int timeoutMs = root.TryGetProperty("timeoutMs", out var toEl) && toEl.TryGetInt32(out int t)
            ? Math.Clamp(t, 500, 120_000)
            : 15_000;

        if (string.IsNullOrWhiteSpace(commandId) || string.IsNullOrWhiteSpace(operation))
        {
            outPackets.Add(BuildError(hdr.SessionTag, "INVALID_COMMAND", "Missing commandId (cid) or operation (op)."));
            return;
        }

        // 1. Check Journal BEFORE performing any side effect (dedup + crash safety)
        var existing = _journal.TryGetCommand(commandId);
        if (existing != null)
        {
            if (existing.Status == CommandLifecycleState.SUCCEEDED && !string.IsNullOrEmpty(existing.ReceiptJson))
            {
                Interlocked.Increment(ref _duplicatesPrevented);
                OnLog?.Invoke($"[DESKPILOT:DEDUP] Returning cached journal receipt for completed command '{commandId}'.");
                outPackets.Add(BuildRawPacket(DeskPilotProtocol.MsgType.CommandResult, hdr.SessionTag, existing.ReceiptJson));
                return;
            }
            if (existing.Status == CommandLifecycleState.UNKNOWN_OUTCOME ||
                existing.Status == CommandLifecycleState.RECONCILIATION_REQUIRED ||
                existing.Status == CommandLifecycleState.EXECUTING)
            {
                Interlocked.Increment(ref _duplicatesPrevented);
                OnLog?.Invoke($"[DESKPILOT:GUARD] Refusing duplicate retry of ambiguous command '{commandId}' (status={existing.Status}).");
                outPackets.Add(SerializeResponse(
                    DeskPilotProtocol.MsgType.CommandResult,
                    hdr.SessionTag,
                    new
                    {
                        commandId,
                        taskId,
                        operation,
                        status = CommandLifecycleState.RECONCILIATION_REQUIRED.ToString(),
                        errorCode = "RECONCILIATION_REQUIRED",
                        errorMessage = "Command outcome is unknown after interruption; reconcile before manual retry.",
                        stateVersion = existing.StateVersion
                    }));
                return;
            }
        }

        JsonElement args = root.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Object
            ? argsEl
            : JsonDocument.Parse("{}").RootElement;
        string argsJson = args.GetRawText();

        ulong? expectedStateVersion = null;
        if (root.TryGetProperty("pre", out var preEl) &&
            preEl.ValueKind == JsonValueKind.Object &&
            preEl.TryGetProperty("expectedStateVersion", out var esvEl) &&
            esvEl.TryGetUInt64(out ulong esv))
        {
            expectedStateVersion = esv;
        }

        // Windows execution boundary gate: reject HIGH risk operations unless explicit user approval flag set
        bool explicitApproval = root.TryGetProperty("approvedByUser", out var apEl) &&
                                apEl.ValueKind == JsonValueKind.True;
        if (string.Equals(risk, "HIGH", StringComparison.OrdinalIgnoreCase) && !explicitApproval)
        {
            outPackets.Add(SerializeResponse(
                DeskPilotProtocol.MsgType.CommandResult,
                hdr.SessionTag,
                new
                {
                    commandId,
                    taskId,
                    operation,
                    status = CommandLifecycleState.FAILED.ToString(),
                    errorCode = "APPROVAL_REQUIRED",
                    errorMessage = "High-risk command rejected at Windows boundary without approvedByUser=true.",
                    stateVersion = _tier2.CurrentStateVersion
                }));
            return;
        }

        // 2. Send immediate ACK & record EXECUTING in durable SQLite WAL BEFORE running side effect
        ulong svBefore = _tier2.CurrentStateVersion;
        _journal.RecordValidatedAndExecuting(commandId, taskId, sessionId, hdr.Sequence, operation, argsJson, risk, svBefore);
        outPackets.Add(SerializeResponse(
            DeskPilotProtocol.MsgType.CommandAck,
            hdr.SessionTag,
            new { commandId, taskId, status = CommandLifecycleState.EXECUTING.ToString(), stateVersion = svBefore }));

        OnCommandActivity?.Invoke(operation, $"Running {commandId}");

        using var cts = new CancellationTokenSource(timeoutMs);
        _inFlightCts[commandId] = cts;

        TierExecutionResult result;
        try
        {
            result = await Task.Run(() => DispatchToTier(operation, args, expectedStateVersion, cts.Token), cts.Token);
        }
        catch (OperationCanceledException)
        {
            result = new TierExecutionResult(
                false, operation, "NONE",
                JsonSerializer.SerializeToElement(new { errorCode = "TIMEOUT_OR_CANCELLED", message = "Command timed out or was cancelled." }),
                "TIMEOUT_OR_CANCELLED", "Command timed out or was cancelled.");
        }
        finally
        {
            _inFlightCts.TryRemove(commandId, out _);
        }

        ulong svAfter = _tier2.CurrentStateVersion;
        var finalState = result.Success ? CommandLifecycleState.SUCCEEDED : CommandLifecycleState.FAILED;
        var resultPayloadObj = new
        {
            commandId,
            taskId,
            operation,
            tierUsed = result.TierUsed,
            status = finalState.ToString(),
            stateVersion = svAfter,
            output = result.OutputJson,
            errorCode = result.ErrorCode,
            errorMessage = result.ErrorMessage
        };
        string receiptJson = JsonSerializer.Serialize(resultPayloadObj);

        _journal.RecordOutcome(commandId, finalState, svAfter, receiptJson, result.ErrorCode, result.ErrorMessage);
        Interlocked.Increment(ref _commandsExecuted);

        OnCommandActivity?.Invoke(operation, $"{finalState} (sv={svAfter})");
        outPackets.Add(BuildRawPacket(DeskPilotProtocol.MsgType.CommandResult, hdr.SessionTag, receiptJson));
    }

    private TierExecutionResult DispatchToTier(
        string operation,
        JsonElement args,
        ulong? expectedStateVersion,
        CancellationToken ct)
    {
        if (_tier1.CanHandle(operation))
            return _tier1.Execute(operation, args, ct);
        if (_tier2.CanHandle(operation))
            return _tier2.Execute(operation, args, expectedStateVersion);
        if (_tier3.CanHandle(operation))
            return _tier3.Execute(operation, args);

        return new TierExecutionResult(
            false,
            operation,
            "NONE",
            JsonSerializer.SerializeToElement(new { errorCode = "UNSUPPORTED_OPERATION", message = $"Unknown operation '{operation}'" }),
            "UNSUPPORTED_OPERATION",
            $"Unknown operation '{operation}'");
    }

    public async Task PushCapabilityRegistrationAsync(uint sessionTag)
    {
        if (_ipcClient == null) return;
        byte[] pkt = SerializeResponse(
            DeskPilotProtocol.MsgType.CapabilityRegister,
            sessionTag,
            _registry.BuildRegistrationPayload(_tier1, _tier2, _inputService.IsRemoteControlAllowed));
        await _ipcClient.SendPacketAsync(pkt);
    }

    public void EmergencyStopAll()
    {
        _inputService.EmergencyStop();
        foreach (var kv in _inFlightCts)
        {
            try { kv.Value.Cancel(); } catch { }
            _journal.TryCancelCommand(kv.Key, "Windows local Emergency Stop triggered");
        }
        OnLog?.Invoke("[DESKPILOT:EMERGENCY_STOP] Cancelled all in-flight DeskPilot tasks and revoked remote input.");
    }

    private byte[] SerializeResponse(DeskPilotProtocol.MsgType type, uint sessionTag, object payload)
    {
        string json = JsonSerializer.Serialize(payload);
        return BuildRawPacket(type, sessionTag, json);
    }

    private byte[] BuildRawPacket(DeskPilotProtocol.MsgType type, uint sessionTag, string json)
    {
        ulong seq = Interlocked.Increment(ref _outboundSeq);
        return DeskPilotProtocol.SerializePacket(type, seq, sessionTag, json);
    }

    private byte[] BuildError(uint sessionTag, string code, string message) =>
        SerializeResponse(DeskPilotProtocol.MsgType.Error, sessionTag, new { status = "FAILED", errorCode = code, errorMessage = message });

    private static string? GetOptionalString(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    public void Dispose()
    {
        foreach (var kv in _inFlightCts)
        {
            try { kv.Value.Cancel(); kv.Value.Dispose(); } catch { }
        }
        _journal.Dispose();
    }
}
