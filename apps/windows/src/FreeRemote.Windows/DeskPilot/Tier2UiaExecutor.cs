using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Windows.Automation;
using FreeRemote.Windows.Input;

namespace FreeRemote.Windows.DeskPilot;

public sealed record UiaNodeSnapshot(
    string NodeId,
    string Name,
    string ControlType,
    string AutomationId,
    string? Value,
    bool IsEnabled,
    bool HasFocus,
    int X,
    int Y,
    int Width,
    int Height
);

/// <summary>
/// Tier 2: Windows UI Automation semantic inspection & interaction engine.
/// Maintains versioned state and compact delta computation so autonomous orchestration
/// inspects UI controls cleanly without full-screen video streaming.
/// </summary>
public sealed class Tier2UiaExecutor
{
    private readonly InputInjectionService _inputService;
    private readonly object _stateLock = new();
    private ulong _stateVersion = 1;
    private Dictionary<string, UiaNodeSnapshot> _lastSnapshot = new();
    private readonly Func<IReadOnlyList<UiaNodeSnapshot>> _snapshotProvider;

    public ulong CurrentStateVersion
    {
        get { lock (_stateLock) return _stateVersion; }
    }

    public Tier2UiaExecutor(
        InputInjectionService inputService,
        Func<IReadOnlyList<UiaNodeSnapshot>>? customSnapshotProvider = null)
    {
        _inputService = inputService;
        _snapshotProvider = customSnapshotProvider ?? CaptureLiveUiaSnapshot;
    }

    public bool CanHandle(string operation) => operation switch
    {
        "uia.inspect_tree" or "uia.invoke" or "uia.set_value" or "uia.select_item" => true,
        _ => false
    };

    public object ComputeDeltaPayload(ulong sinceVersion)
    {
        IReadOnlyList<UiaNodeSnapshot> current = _snapshotProvider();
        lock (_stateLock)
        {
            var currentMap = current.ToDictionary(n => n.NodeId, StringComparer.Ordinal);

            if (sinceVersion == 0 || sinceVersion > _stateVersion || _lastSnapshot.Count == 0)
            {
                _stateVersion++;
                _lastSnapshot = currentMap;
                return new
                {
                    mode = "FULL_SNAPSHOT",
                    stateVersion = _stateVersion,
                    nodeCount = current.Count,
                    nodes = current
                };
            }

            var added = new List<UiaNodeSnapshot>();
            var changed = new List<UiaNodeSnapshot>();
            var removed = new List<string>();

            foreach (var kv in currentMap)
            {
                if (!_lastSnapshot.TryGetValue(kv.Key, out var prev))
                    added.Add(kv.Value);
                else if (prev != kv.Value)
                    changed.Add(kv.Value);
            }

            foreach (string oldId in _lastSnapshot.Keys)
            {
                if (!currentMap.ContainsKey(oldId))
                    removed.Add(oldId);
            }

            bool modified = added.Count > 0 || changed.Count > 0 || removed.Count > 0;
            if (modified)
            {
                _stateVersion++;
                _lastSnapshot = currentMap;
            }

            return new
            {
                mode = "DELTA",
                baseVersion = sinceVersion,
                stateVersion = _stateVersion,
                unchanged = !modified,
                added,
                changed,
                removed
            };
        }
    }

    public TierExecutionResult Execute(string operation, JsonElement args, ulong? expectedStateVersion)
    {
        lock (_stateLock)
        {
            if (expectedStateVersion.HasValue && expectedStateVersion.Value != _stateVersion)
            {
                return Fail(
                    operation,
                    "PRECONDITION_FAILED",
                    $"Desktop semantic state changed (expected version {expectedStateVersion.Value}, current {_stateVersion}). Refresh state before acting."
                );
            }
        }

        if (operation == "uia.inspect_tree")
        {
            ulong since = 0;
            if (args.TryGetProperty("sinceVersion", out var svEl) && svEl.TryGetUInt64(out ulong v))
                since = v;
            object delta = ComputeDeltaPayload(since);
            return new TierExecutionResult(true, operation, "TIER2_UIA", JsonSerializer.SerializeToElement(delta));
        }

        // UIA mutating actions enforce the Windows owner permission gate
        if (!_inputService.IsRemoteControlAllowed)
        {
            return Fail(operation, "PERMISSION_DENIED", "UIA interaction blocked because Remote Control is disabled by Windows owner.");
        }

        try
        {
            string targetName = args.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
                ? nEl.GetString() ?? string.Empty
                : string.Empty;
            string automationId = args.TryGetProperty("automationId", out var aEl) && aEl.ValueKind == JsonValueKind.String
                ? aEl.GetString() ?? string.Empty
                : string.Empty;
            string windowTitle = args.TryGetProperty("windowTitle", out var wEl) && wEl.ValueKind == JsonValueKind.String
                ? wEl.GetString() ?? string.Empty
                : string.Empty;

            if (string.IsNullOrWhiteSpace(targetName) && string.IsNullOrWhiteSpace(automationId))
                return Fail(operation, "INVALID_ARGS", "Either 'name' or 'automationId' must be provided.");

            AutomationElement? element = FindElement(targetName, automationId, windowTitle);
            if (element == null)
                return Fail(operation, "ELEMENT_NOT_FOUND", $"No accessible UIA element matched name='{targetName}', automationId='{automationId}'.");

            switch (operation)
            {
                case "uia.invoke":
                    if (element.TryGetCurrentPattern(InvokePattern.Pattern, out object? invObj) && invObj is InvokePattern inv)
                    {
                        inv.Invoke();
                        ulong nextVer = AdvanceVersion();
                        return Ok(operation, new { invoked = true, targetName, automationId, stateVersion = nextVer });
                    }
                    return Fail(operation, "PATTERN_UNSUPPORTED", "Element does not support UIA InvokePattern.");

                case "uia.set_value":
                    string value = args.TryGetProperty("value", out var vEl) && vEl.ValueKind == JsonValueKind.String
                        ? vEl.GetString() ?? string.Empty
                        : throw new ArgumentException("Missing 'value' string");
                    if (element.TryGetCurrentPattern(ValuePattern.Pattern, out object? valObj) && valObj is ValuePattern vp)
                    {
                        vp.SetValue(value);
                        ulong nextVer = AdvanceVersion();
                        return Ok(operation, new { updated = true, targetName, automationId, length = value.Length, stateVersion = nextVer });
                    }
                    return Fail(operation, "PATTERN_UNSUPPORTED", "Element does not support UIA ValuePattern.");

                case "uia.select_item":
                    if (element.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object? selObj) && selObj is SelectionItemPattern sip)
                    {
                        sip.Select();
                        ulong nextVer = AdvanceVersion();
                        return Ok(operation, new { selected = true, targetName, automationId, stateVersion = nextVer });
                    }
                    return Fail(operation, "PATTERN_UNSUPPORTED", "Element does not support UIA SelectionItemPattern.");

                default:
                    return Fail(operation, "UNSUPPORTED_OPERATION", operation);
            }
        }
        catch (Exception ex)
        {
            return Fail(operation, "UIA_ERROR", ex.Message);
        }
    }

    private ulong AdvanceVersion()
    {
        lock (_stateLock)
        {
            _stateVersion++;
            return _stateVersion;
        }
    }

    private static AutomationElement? FindElement(string name, string automationId, string windowTitle = "")
    {
        AutomationElement scopeRoot = AutomationElement.RootElement;
        if (!string.IsNullOrWhiteSpace(windowTitle))
        {
            var topWindows = AutomationElement.RootElement.FindAll(TreeScope.Children, Condition.TrueCondition);
            for (int i = 0; i < topWindows.Count; i++)
            {
                string? title = topWindows[i].Current.Name;
                if (!string.IsNullOrEmpty(title) && title.Contains(windowTitle, StringComparison.OrdinalIgnoreCase))
                {
                    scopeRoot = topWindows[i];
                    break;
                }
            }
        }

        var conditions = new List<Condition>();
        if (!string.IsNullOrWhiteSpace(name))
            conditions.Add(new PropertyCondition(AutomationElement.NameProperty, name));
        if (!string.IsNullOrWhiteSpace(automationId))
            conditions.Add(new PropertyCondition(AutomationElement.AutomationIdProperty, automationId));

        Condition cond = conditions.Count == 1 ? conditions[0] : new AndCondition(conditions.ToArray());
        return scopeRoot.FindFirst(TreeScope.Descendants, cond);
    }

    private static IReadOnlyList<UiaNodeSnapshot> CaptureLiveUiaSnapshot()
    {
        var list = new List<UiaNodeSnapshot>(64);
        try
        {
            var root = AutomationElement.RootElement;
            if (root == null) return list;

            var windows = root.FindAll(TreeScope.Children, Condition.TrueCondition);
            int windowCount = Math.Min(windows.Count, 12);
            for (int w = 0; w < windowCount && list.Count < 80; w++)
            {
                var win = windows[w];
                AddElementIfValid(win, $"w{w}", list);

                var children = win.FindAll(TreeScope.Children, Condition.TrueCondition);
                int childCap = Math.Min(children.Count, 8);
                for (int c = 0; c < childCap && list.Count < 80; c++)
                {
                    AddElementIfValid(children[c], $"w{w}.c{c}", list);
                }
            }
        }
        catch
        {
            // Headless environments (e.g. CI without active desktop session) return compact empty snapshot cleanly.
        }
        return list;
    }

    private static void AddElementIfValid(AutomationElement el, string fallbackId, List<UiaNodeSnapshot> list)
    {
        try
        {
            var cur = el.Current;
            string name = cur.Name ?? string.Empty;
            string aid = cur.AutomationId ?? string.Empty;
            if (string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(aid))
                return;

            string? val = null;
            if (el.TryGetCurrentPattern(ValuePattern.Pattern, out object? vpObj) && vpObj is ValuePattern vp)
            {
                val = vp.Current.Value;
                if (val != null && val.Length > 120) val = val[..120];
            }

            var rect = cur.BoundingRectangle;
            int x = double.IsInfinity(rect.X) ? 0 : (int)rect.X;
            int y = double.IsInfinity(rect.Y) ? 0 : (int)rect.Y;
            int w = double.IsInfinity(rect.Width) ? 0 : (int)rect.Width;
            int h = double.IsInfinity(rect.Height) ? 0 : (int)rect.Height;

            string nodeId = !string.IsNullOrWhiteSpace(aid) ? $"{cur.ControlType.ProgrammaticName}:{aid}" : fallbackId;
            list.Add(new UiaNodeSnapshot(
                NodeId: nodeId,
                Name: name.Length > 96 ? name[..96] : name,
                ControlType: cur.ControlType.ProgrammaticName ?? "Control",
                AutomationId: aid,
                Value: val,
                IsEnabled: cur.IsEnabled,
                HasFocus: cur.HasKeyboardFocus,
                X: x,
                Y: y,
                Width: w,
                Height: h
            ));
        }
        catch
        {
        }
    }

    private static TierExecutionResult Ok(string op, object payload) =>
        new(true, op, "TIER2_UIA", JsonSerializer.SerializeToElement(payload));

    private static TierExecutionResult Fail(string op, string code, string msg) =>
        new(false, op, "TIER2_UIA", JsonSerializer.SerializeToElement(new { errorCode = code, message = msg }), code, msg);
}
