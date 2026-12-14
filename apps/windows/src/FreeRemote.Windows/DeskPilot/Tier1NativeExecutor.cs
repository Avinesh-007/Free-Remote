using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using FreeRemote.Windows.FileTransfer;
using FreeRemote.Windows.Input;

namespace FreeRemote.Windows.DeskPilot;

public sealed record TierExecutionResult(
    bool Success,
    string Operation,
    string TierUsed,
    JsonElement OutputJson,
    string? ErrorCode = null,
    string? ErrorMessage = null
);

/// <summary>
/// Tier 1: Native Windows execution engine (sandboxed filesystem APIs, Office/PDF extractors,
/// pure C# PDF export, system telemetry, allowlisted apps, permission-gated clipboard).
/// Zero AI logic; strictly enforces allowed directories and reparse-point guards.
/// </summary>
public sealed class Tier1NativeExecutor
{
    private static readonly HashSet<string> AllowlistedApps = new(StringComparer.OrdinalIgnoreCase)
    {
        "notepad.exe",
        "calc.exe",
        "mspaint.exe",
        "explorer.exe"
    };

    private static readonly string[] DefaultDocExtensions =
    {
        ".txt", ".md", ".csv", ".json", ".log", ".docx", ".xlsx", ".pdf"
    };

    private readonly List<string> _allowedRoots;
    private readonly InputInjectionService _inputService;
    private bool _allowClipboardWrite;

    public IReadOnlyList<string> AllowedRoots => _allowedRoots;
    public string DemoWorkspacePath { get; }

    public bool AllowClipboardWrite
    {
        get => _allowClipboardWrite;
        set => _allowClipboardWrite = value;
    }

    public Tier1NativeExecutor(InputInjectionService inputService, IEnumerable<string>? customAllowedRoots = null)
    {
        _inputService = inputService;
        if (customAllowedRoots != null)
        {
            _allowedRoots = customAllowedRoots
                .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                .Select(Path.GetFullPath)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            DemoWorkspacePath = _allowedRoots.FirstOrDefault() ?? DemoWorkspaceManager.GetDefaultWorkspacePath();
        }
        else
        {
            DemoWorkspacePath = DemoWorkspaceManager.GetDefaultWorkspacePath();
            try
            {
                if (!Directory.Exists(DemoWorkspacePath))
                    DemoWorkspaceManager.PrepareCleanDemoWorkspace(DemoWorkspacePath);
            }
            catch
            {
            }

            var candidates = new[]
            {
                DemoWorkspacePath,
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
            };
            _allowedRoots = candidates
                .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                .Select(Path.GetFullPath)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }

    public bool CanHandle(string operation) => operation switch
    {
        "fs.list" or "fs.search" or "fs.read_text" or "fs.stat" or "fs.write_text"
            or "fs.verify_file" or "doc.read_document" or "doc.export_pdf"
            or "sys.info" or "clipboard.get" or "clipboard.set" or "app.launch_allowlisted" => true,
        _ => false
    };

    public TierExecutionResult Execute(string operation, JsonElement args, CancellationToken ct)
    {
        try
        {
            return operation switch
            {
                "fs.list" => ExecuteList(args, ct),
                "fs.search" => ExecuteSearch(args, ct),
                "fs.read_text" or "doc.read_document" => ExecuteReadDocument(operation, args),
                "fs.stat" => ExecuteStat(args),
                "fs.write_text" => ExecuteWriteText(args),
                "doc.export_pdf" => ExecuteExportPdf(args),
                "fs.verify_file" => ExecuteVerifyFile(args),
                "sys.info" => ExecuteSysInfo(),
                "clipboard.get" => ExecuteClipboardGet(),
                "clipboard.set" => ExecuteClipboardSet(args),
                "app.launch_allowlisted" => ExecuteLaunchAllowlisted(args),
                _ => Fail(operation, "UNSUPPORTED_OPERATION", $"Unsupported Tier 1 operation '{operation}'.")
            };
        }
        catch (UnauthorizedAccessException ex)
        {
            return Fail(operation, "PATH_DENIED", ex.Message);
        }
        catch (OperationCanceledException)
        {
            return Fail(operation, "CANCELLED", "Operation was cancelled.");
        }
        catch (Exception ex)
        {
            return Fail(operation, "EXECUTION_ERROR", ex.Message);
        }
    }

    private TierExecutionResult ExecuteList(JsonElement args, CancellationToken ct)
    {
        string rawPath = GetOptionalString(args, "path") ?? _allowedRoots.FirstOrDefault()
            ?? throw new InvalidOperationException("No permitted root directories configured.");
        string validatedDir = ValidateExistingDirectory(rawPath);

        int maxEntries = Math.Clamp(GetOptionalInt(args, "limit", 64), 1, 250);
        var entries = new List<object>();

        foreach (string dir in Directory.EnumerateDirectories(validatedDir))
        {
            ct.ThrowIfCancellationRequested();
            if (entries.Count >= maxEntries) break;
            var di = new DirectoryInfo(dir);
            if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
            entries.Add(new
            {
                name = di.Name,
                path = di.FullName,
                isDir = true,
                sizeBytes = 0L,
                modifiedUtc = di.LastWriteTimeUtc.ToString("O")
            });
        }

        foreach (string file in Directory.EnumerateFiles(validatedDir))
        {
            ct.ThrowIfCancellationRequested();
            if (entries.Count >= maxEntries) break;
            var fi = new FileInfo(file);
            if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
            entries.Add(new
            {
                name = fi.Name,
                path = fi.FullName,
                isDir = false,
                sizeBytes = fi.Length,
                extension = fi.Extension.ToLowerInvariant(),
                modifiedUtc = fi.LastWriteTimeUtc.ToString("O")
            });
        }

        return Ok("fs.list", new { directory = validatedDir, count = entries.Count, entries });
    }

    private TierExecutionResult ExecuteSearch(JsonElement args, CancellationToken ct)
    {
        string? rawRoot = GetOptionalString(args, "root");
        var roots = new List<string>();
        if (!string.IsNullOrWhiteSpace(rawRoot))
        {
            roots.Add(ValidateExistingDirectory(rawRoot));
        }
        else
        {
            roots.AddRange(_allowedRoots.Where(Directory.Exists));
        }

        string query = (GetOptionalString(args, "query") ?? string.Empty).Trim();
        int maxResults = Math.Clamp(GetOptionalInt(args, "limit", 20), 1, 100);
        var extFilter = new HashSet<string>(DefaultDocExtensions, StringComparer.OrdinalIgnoreCase);
        if (args.TryGetProperty("extensions", out var extEl) && extEl.ValueKind == JsonValueKind.Array)
        {
            var custom = extEl.EnumerateArray()
                .Where(e => e.ValueKind == JsonValueKind.String)
                .Select(e => e.GetString()!)
                .Where(s => s.StartsWith('.'))
                .ToList();
            if (custom.Count > 0)
            {
                extFilter.Clear();
                foreach (var c in custom) extFilter.Add(c);
            }
        }

        var found = new List<(DateTime ModifiedUtc, string Path, string Name, long Size, string Ext)>();
        foreach (string root in roots)
        {
            SearchDirectorySafe(root, query, extFilter, maxDepth: 4, currentDepth: 0, found, ct);
        }

        var sorted = found
            .OrderByDescending(f => f.ModifiedUtc)
            .Take(maxResults)
            .Select(f => new
            {
                name = f.Name,
                path = f.Path,
                sizeBytes = f.Size,
                extension = f.Ext,
                modifiedUtc = f.ModifiedUtc.ToString("O")
            })
            .ToList();

        return Ok("fs.search", new
        {
            query,
            rootsScanned = roots.Count,
            count = sorted.Count,
            matches = sorted
        });
    }

    private void SearchDirectorySafe(
        string dir,
        string query,
        HashSet<string> extFilter,
        int maxDepth,
        int currentDepth,
        List<(DateTime ModifiedUtc, string Path, string Name, long Size, string Ext)> output,
        CancellationToken ct)
    {
        if (currentDepth > maxDepth || output.Count >= 400) return;
        ct.ThrowIfCancellationRequested();

        if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(dir)) return;

        IEnumerable<string> files;
        try { files = Directory.EnumerateFiles(dir); }
        catch { return; }

        foreach (string f in files)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var fi = new FileInfo(f);
                if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                string ext = fi.Extension.ToLowerInvariant();
                if (extFilter.Count > 0 && !extFilter.Contains(ext)) continue;
                if (!string.IsNullOrEmpty(query) &&
                    !fi.Name.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                    !fi.FullName.Contains(query, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                output.Add((fi.LastWriteTimeUtc, fi.FullName, fi.Name, fi.Length, ext));
            }
            catch { }
        }

        IEnumerable<string> subDirs;
        try { subDirs = Directory.EnumerateDirectories(dir); }
        catch { return; }

        foreach (string sub in subDirs)
        {
            string name = Path.GetFileName(sub);
            if (name.StartsWith('.') || name.Equals("node_modules", StringComparison.OrdinalIgnoreCase))
                continue;
            SearchDirectorySafe(sub, query, extFilter, maxDepth, currentDepth + 1, output, ct);
        }
    }

    private TierExecutionResult ExecuteReadDocument(string operation, JsonElement args)
    {
        string rawPath = GetRequiredString(args, "path");
        string fullPath = ValidateExistingFile(rawPath);
        int maxChars = Math.Clamp(GetOptionalInt(args, "maxChars", 12_000), 128, 32_000);

        var fi = new FileInfo(fullPath);
        if (fi.Length > 25 * 1024 * 1024)
            return Fail(operation, "FILE_TOO_LARGE", "Document exceeds 25 MB native inspection cap.");

        string content = PdfExportUtility.ExtractDocumentText(fullPath, maxChars);
        return Ok(operation, new
        {
            path = fullPath,
            name = fi.Name,
            extension = fi.Extension.ToLowerInvariant(),
            sizeBytes = fi.Length,
            modifiedUtc = fi.LastWriteTimeUtc.ToString("O"),
            content
        });
    }

    private TierExecutionResult ExecuteStat(JsonElement args)
    {
        string rawPath = GetRequiredString(args, "path");
        string validated = ValidateAnyPathInsideAllowedRoots(rawPath, out bool exists, out bool isDir);
        if (!exists)
        {
            return Ok("fs.stat", new { path = validated, exists = false, isDir = false });
        }

        if (isDir)
        {
            var di = new DirectoryInfo(validated);
            return Ok("fs.stat", new
            {
                path = di.FullName,
                exists = true,
                isDir = true,
                modifiedUtc = di.LastWriteTimeUtc.ToString("O")
            });
        }

        var fi = new FileInfo(validated);
        return Ok("fs.stat", new
        {
            path = fi.FullName,
            exists = true,
            isDir = false,
            sizeBytes = fi.Length,
            modifiedUtc = fi.LastWriteTimeUtc.ToString("O")
        });
    }

    private TierExecutionResult ExecuteWriteText(JsonElement args)
    {
        string rawPath = GetRequiredString(args, "path");
        string content = GetRequiredString(args, "content");
        bool overwrite = GetOptionalBool(args, "overwrite", false);

        string targetPath = ValidateTargetFileWritePath(rawPath, overwrite);
        string parentDir = Path.GetDirectoryName(targetPath)!;
        string tempPath = Path.Combine(parentDir, $".dp_tmp_{Guid.NewGuid():N}.tmp");

        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(content);
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            if (File.Exists(targetPath) && !overwrite)
                throw new IOException("Destination already exists and overwrite is false.");

            File.Move(tempPath, targetPath, overwrite);
            byte[] hash = SHA256.HashData(bytes);
            return Ok("fs.write_text", new
            {
                path = targetPath,
                sizeBytes = bytes.Length,
                sha256 = Convert.ToHexString(hash).ToLowerInvariant()
            });
        }
        catch
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            throw;
        }
    }

    private TierExecutionResult ExecuteExportPdf(JsonElement args)
    {
        string rawPath = GetRequiredString(args, "path");
        string title = GetOptionalString(args, "title") ?? "DeskPilot Consolidated Report";
        string body = GetRequiredString(args, "content");
        bool overwrite = GetOptionalBool(args, "overwrite", false);

        if (!rawPath.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase))
            rawPath += ".pdf";

        string targetPath = ValidateTargetFileWritePath(rawPath, overwrite);
        if (File.Exists(targetPath) && overwrite)
            File.Delete(targetPath);

        PdfExportUtility.ExportReportToPdf(targetPath, title, body);
        var verification = PdfExportUtility.VerifyPdfIntegrity(targetPath);
        if (!verification.IsValid)
            return Fail("doc.export_pdf", "PDF_VERIFY_FAILED", verification.FailureReason ?? "PDF verification failed");

        return Ok("doc.export_pdf", new
        {
            path = targetPath,
            sizeBytes = verification.FileSizeBytes,
            pageCount = verification.EstimatedPageCount,
            verified = true,
            preview = verification.ExtractedPreview
        });
    }

    private TierExecutionResult ExecuteVerifyFile(JsonElement args)
    {
        string rawPath = GetRequiredString(args, "path");
        string fullPath = ValidateExistingFile(rawPath);
        long minBytes = GetOptionalInt(args, "minBytes", 1);

        var fi = new FileInfo(fullPath);
        using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        string sha256 = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();

        bool readable = true;
        int pageCount = 0;
        string? note = null;
        if (fi.Extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase))
        {
            var pdfRes = PdfExportUtility.VerifyPdfIntegrity(fullPath);
            readable = pdfRes.IsValid;
            pageCount = pdfRes.EstimatedPageCount;
            note = pdfRes.FailureReason;
        }

        bool sizeOk = fi.Length >= minBytes;
        return Ok("fs.verify_file", new
        {
            path = fullPath,
            exists = true,
            sizeBytes = fi.Length,
            sizeOk,
            readable,
            verified = sizeOk && readable,
            sha256,
            pageCount,
            note
        });
    }

    private TierExecutionResult ExecuteSysInfo()
    {
        return Ok("sys.info", new
        {
            machineName = Environment.MachineName,
            osVersion = Environment.OSVersion.VersionString,
            processorCount = Environment.ProcessorCount,
            remoteInputAllowed = _inputService.IsRemoteControlAllowed,
            clipboardWriteAllowed = _allowClipboardWrite,
            demoWorkspace = DemoWorkspacePath,
            allowedRoots = _allowedRoots
        });
    }

    private TierExecutionResult ExecuteClipboardGet()
    {
        string text = RunOnStaThread(() => System.Windows.Clipboard.ContainsText()
            ? System.Windows.Clipboard.GetText()
            : string.Empty);

        if (text.Length > 8192)
            text = text[..8192];

        return Ok("clipboard.get", new { length = text.Length, text });
    }

    private TierExecutionResult ExecuteClipboardSet(JsonElement args)
    {
        if (!_inputService.IsRemoteControlAllowed && !_allowClipboardWrite)
            return Fail("clipboard.set", "PERMISSION_DENIED", "Clipboard write requires remote control or clipboard permission.");

        string text = GetRequiredString(args, "text");
        RunOnStaThread(() =>
        {
            System.Windows.Clipboard.SetText(text);
            return true;
        });
        return Ok("clipboard.set", new { writtenLength = text.Length });
    }

    private TierExecutionResult ExecuteLaunchAllowlisted(JsonElement args)
    {
        string exe = GetRequiredString(args, "app").Trim();
        if (!AllowlistedApps.Contains(exe))
            return Fail("app.launch_allowlisted", "APP_NOT_ALLOWLISTED", $"Application '{exe}' is not in the DeskPilot allowlist.");

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false
        };
        var proc = Process.Start(psi);
        return Ok("app.launch_allowlisted", new { app = exe, pid = proc?.Id ?? 0 });
    }

    private string ValidateExistingDirectory(string rawPath)
    {
        string full = Path.GetFullPath(rawPath);
        EnsureInsideAllowedRoots(full);
        if (!Directory.Exists(full))
            throw new DirectoryNotFoundException($"Directory does not exist: {full}");
        if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(full))
            throw new UnauthorizedAccessException($"Directory contains a reparse point / symlink: {full}");
        return full;
    }

    private string ValidateExistingFile(string rawPath)
    {
        string full = Path.GetFullPath(rawPath);
        string? parent = Path.GetDirectoryName(full);
        if (string.IsNullOrEmpty(parent))
            throw new UnauthorizedAccessException("Invalid file path.");
        EnsureInsideAllowedRoots(parent);
        if (!File.Exists(full))
            throw new FileNotFoundException("File not found.", full);
        if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(full))
            throw new UnauthorizedAccessException($"File or ancestor contains reparse point: {full}");
        return full;
    }

    private string ValidateTargetFileWritePath(string rawPath, bool overwrite)
    {
        string fileName = Path.GetFileName(rawPath);
        string sanitizedName = FileTransferProtocol.SanitizeFileName(fileName);
        string? rawDir = Path.GetDirectoryName(rawPath);
        string targetDir = string.IsNullOrWhiteSpace(rawDir)
            ? (_allowedRoots.FirstOrDefault() ?? throw new UnauthorizedAccessException("No allowed root folder"))
            : Path.GetFullPath(rawDir);

        EnsureInsideAllowedRoots(targetDir);
        if (!Directory.Exists(targetDir))
            Directory.CreateDirectory(targetDir);

        if (!FileTransferProtocol.ValidateDestinationContainment(targetDir, sanitizedName, out string contained))
            throw new UnauthorizedAccessException($"Path containment / reparse check failed for '{sanitizedName}' inside '{targetDir}'.");
        if (File.Exists(contained) && !overwrite)
            throw new IOException($"Target file already exists and overwrite=false: {contained}");
        return contained;
    }

    private string ValidateAnyPathInsideAllowedRoots(string rawPath, out bool exists, out bool isDir)
    {
        string full = Path.GetFullPath(rawPath);
        EnsureInsideAllowedRoots(full);
        if (Directory.Exists(full))
        {
            if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(full))
                throw new UnauthorizedAccessException("Directory has reparse point.");
            exists = true;
            isDir = true;
            return full;
        }
        if (File.Exists(full))
        {
            if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(full))
                throw new UnauthorizedAccessException("File has reparse point.");
            exists = true;
            isDir = false;
            return full;
        }
        exists = false;
        isDir = false;
        return full;
    }

    private void EnsureInsideAllowedRoots(string candidateFullPath)
    {
        string normalized = Path.GetFullPath(candidateFullPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        foreach (string root in _allowedRoots)
        {
            string normRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (normalized.Equals(normRoot, StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(normRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }
        throw new UnauthorizedAccessException($"Path '{candidateFullPath}' is outside DeskPilot permitted directories.");
    }

    private static T RunOnStaThread<T>(Func<T> action)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
            return action();

        T result = default!;
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try { result = action(); }
            catch (Exception ex) { captured = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(TimeSpan.FromSeconds(5));
        if (captured != null) throw captured;
        return result;
    }

    private static TierExecutionResult Ok(string operation, object payload)
    {
        JsonElement el = JsonSerializer.SerializeToElement(payload);
        return new TierExecutionResult(true, operation, "TIER1_NATIVE", el);
    }

    private static TierExecutionResult Fail(string operation, string code, string msg)
    {
        JsonElement el = JsonSerializer.SerializeToElement(new { errorCode = code, message = msg });
        return new TierExecutionResult(false, operation, "TIER1_NATIVE", el, code, msg);
    }

    private static string GetRequiredString(JsonElement obj, string prop)
    {
        if (obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String)
            return el.GetString() ?? throw new ArgumentException($"Missing '{prop}'");
        throw new ArgumentException($"Required string argument '{prop}' is missing.");
    }

    private static string? GetOptionalString(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static int GetOptionalInt(JsonElement obj, string prop, int fallback) =>
        obj.TryGetProperty(prop, out var el) && el.TryGetInt32(out int val) ? val : fallback;

    private static bool GetOptionalBool(JsonElement obj, string prop, bool fallback) =>
        obj.TryGetProperty(prop, out var el) && (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False)
            ? el.GetBoolean()
            : fallback;
}
