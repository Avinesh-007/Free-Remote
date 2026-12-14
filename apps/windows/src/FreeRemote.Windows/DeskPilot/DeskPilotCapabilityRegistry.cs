using System;
using System.Collections.Generic;

namespace FreeRemote.Windows.DeskPilot;

public sealed record CapabilityDescriptor(
    string Operation,
    string Tier,
    string DefaultRisk,
    string Description
);

/// <summary>
/// Extensible capability registry for the Windows execution endpoint.
/// Reports supported Tier 1/2/3 execution primitives and active policy limits to the Android AI.
/// </summary>
public sealed class DeskPilotCapabilityRegistry
{
    private readonly List<CapabilityDescriptor> _capabilities =
    [
        new("fs.list", "TIER1_NATIVE", "LOW", "List files and subdirectories inside permitted roots"),
        new("fs.search", "TIER1_NATIVE", "LOW", "Search documents across permitted folders by query and extension"),
        new("fs.stat", "TIER1_NATIVE", "LOW", "Check existence, size, and modified timestamp of a file or directory"),
        new("fs.read_text", "TIER1_NATIVE", "LOW", "Read bounded UTF-8 text or document excerpt"),
        new("doc.read_document", "TIER1_NATIVE", "LOW", "Extract text from .txt, .md, .csv, .json, .docx, .xlsx, or .pdf"),
        new("fs.write_text", "TIER1_NATIVE", "MEDIUM", "Atomically write text report inside a permitted folder"),
        new("doc.export_pdf", "TIER1_NATIVE", "MEDIUM", "Generate a multi-page verified PDF report inside a permitted folder"),
        new("fs.verify_file", "TIER1_NATIVE", "LOW", "Verify file existence, size, SHA-256 hash, and PDF readability"),
        new("sys.info", "TIER1_NATIVE", "LOW", "Read host OS, machine name, screen dimensions, and permission flags"),
        new("clipboard.get", "TIER1_NATIVE", "LOW", "Read bounded clipboard text"),
        new("clipboard.set", "TIER1_NATIVE", "MEDIUM", "Write clipboard text when remote control or clipboard permission is enabled"),
        new("app.launch_allowlisted", "TIER1_NATIVE", "MEDIUM", "Launch an allowlisted benign Windows utility"),
        new("uia.inspect_tree", "TIER2_UIA", "LOW", "Inspect open windows and accessible UI Automation controls or state deltas"),
        new("uia.invoke", "TIER2_UIA", "MEDIUM", "Invoke an accessible button or action with stateVersion precondition"),
        new("uia.set_value", "TIER2_UIA", "MEDIUM", "Set text/value on an accessible control with stateVersion precondition"),
        new("uia.select_item", "TIER2_UIA", "MEDIUM", "Select an accessible item with stateVersion precondition"),
        new("visual.capture_region", "TIER3_VISUAL", "LOW", "Capture cropped, compressed adaptive visual fallback region"),
        new("visual.click", "TIER3_VISUAL", "MEDIUM", "Perform permission-gated coordinate mouse click"),
        new("visual.type_text", "TIER3_VISUAL", "MEDIUM", "Perform permission-gated text input")
    ];

    public IReadOnlyList<CapabilityDescriptor> Capabilities => _capabilities;

    public object BuildRegistrationPayload(Tier1NativeExecutor tier1, Tier2UiaExecutor tier2, bool remoteInputAllowed)
    {
        return new
        {
            protocolVersion = DeskPilotProtocol.ProtocolVersion,
            role = "WINDOWS_EXECUTION_ENDPOINT",
            hasLocalAi = false,
            machineName = Environment.MachineName,
            osVersion = Environment.OSVersion.VersionString,
            stateVersion = tier2.CurrentStateVersion,
            remoteInputAllowed,
            demoWorkspace = tier1.DemoWorkspacePath,
            allowedRoots = tier1.AllowedRoots,
            capabilities = _capabilities
        };
    }
}
