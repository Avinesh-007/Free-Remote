using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace FreeRemote.Windows.FileTransfer;

public sealed class FileTransferOfferEventArgs : EventArgs
{
    public ulong TransferId { get; }
    public string OriginalFileName { get; }
    public string SanitizedFileName { get; }
    public ulong FileSize { get; }
    public string FormattedSize => FileReceiverService.FormatBytes(FileSize);
    public string Sha256Hex { get; }

    public FileTransferOfferEventArgs(ulong transferId, string originalFileName, string sanitizedFileName, ulong fileSize, byte[] sha256)
    {
        TransferId = transferId;
        OriginalFileName = originalFileName;
        SanitizedFileName = sanitizedFileName;
        FileSize = fileSize;
        Sha256Hex = Convert.ToHexString(sha256).ToLowerInvariant();
    }
}

public sealed class FileTransferProgressEventArgs : EventArgs
{
    public ulong TransferId { get; }
    public string FileName { get; }
    public ulong BytesReceived { get; }
    public ulong TotalBytes { get; }
    public double ProgressPercentage => TotalBytes == 0 ? 100.0 : ((double)BytesReceived / TotalBytes) * 100.0;

    public FileTransferProgressEventArgs(ulong transferId, string fileName, ulong bytesReceived, ulong totalBytes)
    {
        TransferId = transferId;
        FileName = fileName;
        BytesReceived = bytesReceived;
        TotalBytes = totalBytes;
    }
}

public sealed class FileTransferCompletedEventArgs : EventArgs
{
    public ulong TransferId { get; }
    public string FileName { get; }
    public string SavedFullPath { get; }
    public ulong FileSize { get; }

    public FileTransferCompletedEventArgs(ulong transferId, string fileName, string savedFullPath, ulong fileSize)
    {
        TransferId = transferId;
        FileName = fileName;
        SavedFullPath = savedFullPath;
        FileSize = fileSize;
    }
}

public sealed class FileTransferFailedEventArgs : EventArgs
{
    public ulong TransferId { get; }
    public string FileName { get; }
    public string Reason { get; }

    public FileTransferFailedEventArgs(ulong transferId, string fileName, string reason)
    {
        TransferId = transferId;
        FileName = fileName;
        Reason = reason;
    }
}

public sealed class ReceivingTransferState : IDisposable
{
    public ulong TransferId { get; init; }
    public string OriginalFileName { get; init; } = string.Empty;
    public string SanitizedFileName { get; set; } = string.Empty;
    public ulong FileSize { get; init; }
    public byte[] ExpectedSha256 { get; init; } = Array.Empty<byte>();
    public string DestinationDirectory { get; set; } = string.Empty;
    public string TempFilePath { get; set; } = string.Empty;
    public FileStream? TempFileStream { get; set; }
    public IncrementalHash? Hasher { get; set; }
    public uint NextExpectedChunkIndex { get; set; }
    public ulong TotalBytesReceived { get; set; }
    public bool IsUserApproved { get; set; }
    public bool IsCompleted { get; set; }
    public DateTimeOffset StartTime { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastActivity { get; set; } = DateTimeOffset.UtcNow;

    public void Dispose()
    {
        try { TempFileStream?.Dispose(); } catch { }
        TempFileStream = null;
        try { Hasher?.Dispose(); } catch { }
        Hasher = null;

        // Clean up partial temporary file if transfer did not complete successfully
        if (!IsCompleted && !string.IsNullOrEmpty(TempFilePath))
        {
            try
            {
                if (File.Exists(TempFilePath))
                    File.Delete(TempFilePath);
            }
            catch { }
        }
    }
}

/// <summary>
/// FreeRemote File Receiving Service (Android -> Windows pipeline).
/// Handles Offer validation, user approval, containment and reparse checks,
/// exclusive temp file creation, sequential chunk streaming, SHA-256 verification,
/// collision resolution, and atomic file promotion.
/// </summary>
public class FileReceiverService : IDisposable
{
    private readonly Func<byte[], Task<bool>> _sendPacketAsync;
    private readonly ConcurrentDictionary<ulong, ReceivingTransferState> _activeTransfers = new();
    private readonly object _offerGate = new();
    private readonly SemaphoreSlim _processingLock = new(1, 1);
    private readonly System.Threading.Timer _watchdogTimer;
    private string _destinationDirectory;
    private bool _disposed;

    public string DestinationDirectory
    {
        get => _destinationDirectory;
        set => _destinationDirectory = value;
    }

    public bool AutoAcceptOffers { get; set; } = false;
    public TimeSpan PendingOfferTimeout { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan TransferInactivityTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public event Action<string>? OnLog;
    public event Action<FileTransferOfferEventArgs>? OnTransferOffered;
    public event Action<FileTransferProgressEventArgs>? OnTransferProgress;
    public event Action<FileTransferCompletedEventArgs>? OnTransferCompleted;
    public event Action<FileTransferFailedEventArgs>? OnTransferFailed;

    public FileReceiverService(Func<byte[], Task<bool>> sendPacketAsync, string? defaultDestinationDirectory = null)
    {
        _sendPacketAsync = sendPacketAsync ?? throw new ArgumentNullException(nameof(sendPacketAsync));
        _destinationDirectory = !string.IsNullOrWhiteSpace(defaultDestinationDirectory)
            ? defaultDestinationDirectory
            : GetDefaultDownloadsDirectory();
        _watchdogTimer = new System.Threading.Timer(
            _ => _ = EnforceTimeoutsAsync(),
            null,
            dueTime: TimeSpan.FromSeconds(2),
            period: TimeSpan.FromSeconds(2));
    }

    public FileReceiverService(FileTransferIpcClient ipcClient, string? defaultDestinationDirectory = null)
        : this(packet => ipcClient.SendPacketAsync(packet), defaultDestinationDirectory)
    {
        if (ipcClient == null) throw new ArgumentNullException(nameof(ipcClient));
        ipcClient.OnPacketReceived += (packet) => _ = ProcessPacketAsync(packet);
        ipcClient.OnDisconnected += HandleIpcDisconnected;
    }

    public static string GetDefaultDownloadsDirectory()
    {
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string downloads = Path.Combine(userProfile, "Downloads", "FreeRemote");
        return downloads;
    }

    public static string FormatBytes(ulong bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024 * 1024 * 1024) return $"{bytes / (1024.0 * 1024.0):F2} MB";
        return $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB";
    }

    public bool HasActiveTransfers => !_activeTransfers.IsEmpty;

    public ReceivingTransferState? GetTransferState(ulong transferId)
    {
        _activeTransfers.TryGetValue(transferId, out var state);
        return state;
    }

    /// <summary>
    /// Processes an incoming raw FRFT packet from the IPC bridge.
    /// </summary>
    public async Task ProcessPacketAsync(byte[] packet)
    {
        if (packet == null || packet.Length < FileTransferProtocol.HeaderSize)
        {
            OnLog?.Invoke("[RECEIVER:WARN] Dropping undersized packet.");
            return;
        }

        if (!FileTransferProtocol.TryParseHeader(packet, out var header))
        {
            OnLog?.Invoke("[RECEIVER:WARN] Dropping packet with invalid FRFT header.");
            return;
        }

        long expectedPacketLength = (long)FileTransferProtocol.HeaderSize + header.PayloadLength;
        if (packet.Length != expectedPacketLength)
        {
            OnLog?.Invoke($"[RECEIVER:WARN] Dropping malformed or truncated FRFT packet (expected {expectedPacketLength} bytes, got {packet.Length}).");
            return;
        }

        if (_disposed) return;

        await _processingLock.WaitAsync();
        try
        {
            if (_disposed) return;

            ReadOnlyMemory<byte> payload = packet.AsMemory(FileTransferProtocol.HeaderSize, (int)header.PayloadLength);

            switch (header.Type)
            {
                case FileTransferProtocol.PacketType.Offer:
                    await HandleOfferAsync(header, payload);
                    break;

                case FileTransferProtocol.PacketType.Data:
                    await HandleDataAsync(header, payload);
                    break;

                case FileTransferProtocol.PacketType.Eof:
                    await HandleEofAsync(header, payload);
                    break;

                case FileTransferProtocol.PacketType.Cancel:
                    await HandleCancelAsync(header, payload);
                    break;

                default:
                    OnLog?.Invoke($"[RECEIVER:WARN] Unexpected packet type {header.Type} received on incoming receiving pipeline.");
                    break;
            }
        }
        finally
        {
            _processingLock.Release();
        }
    }

    private async Task HandleOfferAsync(FileTransferProtocol.Header header, ReadOnlyMemory<byte> payload)
    {
        if (!FileTransferProtocol.TryParseOffer(payload.Span, out var offer))
        {
            OnLog?.Invoke($"[RECEIVER:REJECT] Malformed Offer payload for TransferId {header.TransferId:x16}.");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.InvalidMetadata);
            return;
        }

        // 1. Direction validation: Android -> Windows must be ClientToHost (1)
        if (offer.Direction != FileTransferProtocol.TransferDirection.ClientToHost)
        {
            OnLog?.Invoke($"[RECEIVER:REJECT] Invalid transfer direction {offer.Direction}. Host expects ClientToHost (1).");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.DisallowedByPolicy);
            return;
        }

        // 2. File size boundary: <= 2 GB
        if (offer.FileSize > (ulong)FileTransferProtocol.MaxFileSize)
        {
            OnLog?.Invoke($"[RECEIVER:REJECT] File size {offer.FileSize} exceeds maximum 2 GB.");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.InvalidMetadata);
            return;
        }

        // 3. SHA-256 digest format check (must be 32 bytes)
        if (offer.Sha256 == null || offer.Sha256.Length != 32)
        {
            OnLog?.Invoke("[RECEIVER:REJECT] Invalid SHA-256 length in Offer.");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.InvalidMetadata);
            return;
        }

        // 4. Filename sanitization
        string sanitized = FileTransferProtocol.SanitizeFileName(offer.FileName);
        if (string.IsNullOrWhiteSpace(sanitized))
        {
            OnLog?.Invoke("[RECEIVER:REJECT] Filename sanitization produced empty filename.");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.InvalidMetadata);
            return;
        }

        // 5. Concurrent offer / transfer gate (prevents overwriting single pending/active UI slot)
        bool busy;
        lock (_offerGate)
        {
            busy = !_activeTransfers.IsEmpty;
        }
        if (busy)
        {
            OnLog?.Invoke($"[RECEIVER:REJECT] TransferId {header.TransferId:x16} rejected: another transfer or pending offer is already active.");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.BusyTransferInProgress);
            return;
        }

        // 6. Pre-validate destination directory containment and reparse points
        string targetDir = _destinationDirectory;
        if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(targetDir) ||
            !FileTransferProtocol.ValidateDestinationContainment(targetDir, sanitized, out _))
        {
            OnLog?.Invoke($"[RECEIVER:REJECT] Target destination '{targetDir}' failed containment or reparse point check.");
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.DisallowedByPolicy);
            return;
        }

        // 7. Check available free disk space
        try
        {
            string fullTargetDir = Path.GetFullPath(targetDir);
            string? root = Path.GetPathRoot(fullTargetDir);
            if (!string.IsNullOrEmpty(root))
            {
                var driveInfo = new DriveInfo(root);
                if (driveInfo.IsReady && driveInfo.AvailableFreeSpace < (long)offer.FileSize)
                {
                    OnLog?.Invoke($"[RECEIVER:REJECT] Insufficient disk space on drive '{root}'. Required: {offer.FileSize}, Available: {driveInfo.AvailableFreeSpace}");
                    await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.InsufficientDiskSpace);
                    return;
                }
            }
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:WARN] Could not check free disk space: {ex.Message}");
        }

        // Create pending transfer state
        var state = new ReceivingTransferState
        {
            TransferId = header.TransferId,
            OriginalFileName = offer.FileName,
            SanitizedFileName = sanitized,
            FileSize = offer.FileSize,
            ExpectedSha256 = offer.Sha256,
            DestinationDirectory = targetDir,
            IsUserApproved = false
        };

        bool added;
        lock (_offerGate)
        {
            added = _activeTransfers.IsEmpty && _activeTransfers.TryAdd(header.TransferId, state);
        }
        if (!added)
        {
            await SendResponseAsync(header.TransferId, FileTransferProtocol.ResponseStatus.BusyTransferInProgress);
            return;
        }

        OnLog?.Invoke($"[RECEIVER:OFFER] Incoming file offer '{sanitized}' ({FormatBytes(offer.FileSize)}) [TransferId: {header.TransferId:x16}].");

        var eventArgs = new FileTransferOfferEventArgs(
            header.TransferId,
            offer.FileName,
            sanitized,
            offer.FileSize,
            offer.Sha256
        );

        OnTransferOffered?.Invoke(eventArgs);

        if (AutoAcceptOffers)
        {
            await AcceptOfferCoreAsync(header.TransferId, targetDir);
        }
    }

    /// <summary>
    /// Accepts a pending incoming transfer offer, sets up the exclusive temporary file and incremental hasher,
    /// and replies with FRFT_RESPONSE(Accepted).
    /// </summary>
    public async Task<bool> AcceptOfferAsync(ulong transferId, string? destinationDirectory = null)
    {
        if (_disposed) return false;
        await _processingLock.WaitAsync();
        try
        {
            if (_disposed) return false;
            return await AcceptOfferCoreAsync(transferId, destinationDirectory);
        }
        finally
        {
            _processingLock.Release();
        }
    }

    private async Task<bool> AcceptOfferCoreAsync(ulong transferId, string? destinationDirectory = null)
    {
        if (!_activeTransfers.TryGetValue(transferId, out var state))
        {
            OnLog?.Invoke($"[RECEIVER:WARN] AcceptOfferAsync called for unknown TransferId {transferId:x16}.");
            return false;
        }

        if (state.IsUserApproved)
        {
            return true; // Already approved
        }

        string destDir = !string.IsNullOrWhiteSpace(destinationDirectory)
            ? destinationDirectory
            : _destinationDirectory;

        try
        {
            Directory.CreateDirectory(destDir);
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:ERROR] Failed to create destination directory '{destDir}': {ex.Message}");
            await SendResponseAsync(transferId, FileTransferProtocol.ResponseStatus.DisallowedByPolicy);
            state.Dispose();
            _activeTransfers.TryRemove(transferId, out _);
            return false;
        }

        // Re-validate containment and reparse points immediately before file creation
        if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(destDir) ||
            !FileTransferProtocol.ValidateDestinationContainment(destDir, state.SanitizedFileName, out _))
        {
            OnLog?.Invoke($"[RECEIVER:SECURITY] Re-validation of destination '{destDir}' failed before file creation.");
            await SendResponseAsync(transferId, FileTransferProtocol.ResponseStatus.DisallowedByPolicy);
            state.Dispose();
            _activeTransfers.TryRemove(transferId, out _);
            return false;
        }

        // Create isolated exclusive temporary file: .frft_tmp_<TransferId>_<Guid>.part
        string tempFileName = $".frft_tmp_{transferId:x16}_{Guid.NewGuid():N}.part";
        if (!FileTransferProtocol.ValidateDestinationContainment(destDir, tempFileName, out string tempFullPath))
        {
            OnLog?.Invoke("[RECEIVER:SECURITY] Temp filename failed destination containment.");
            await SendResponseAsync(transferId, FileTransferProtocol.ResponseStatus.DisallowedByPolicy);
            state.Dispose();
            _activeTransfers.TryRemove(transferId, out _);
            return false;
        }

        FileStream tempStream;
        try
        {
            tempStream = new FileStream(
                tempFullPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: FileTransferProtocol.MaxChunkDataSize,
                FileOptions.Asynchronous | FileOptions.WriteThrough
            );
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:ERROR] Failed to create exclusive temporary file '{tempFullPath}': {ex.Message}");
            await SendResponseAsync(transferId, FileTransferProtocol.ResponseStatus.InsufficientDiskSpace);
            state.Dispose();
            _activeTransfers.TryRemove(transferId, out _);
            return false;
        }

        state.DestinationDirectory = destDir;
        state.TempFilePath = tempFullPath;
        state.TempFileStream = tempStream;
        state.Hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        state.NextExpectedChunkIndex = 0;
        state.TotalBytesReceived = 0;
        state.LastActivity = DateTimeOffset.UtcNow;
        state.IsUserApproved = true;

        OnLog?.Invoke($"[RECEIVER:ACCEPTED] Transfer {transferId:x16} accepted. Writing temporary file to: {tempFullPath}");
        await SendResponseAsync(transferId, FileTransferProtocol.ResponseStatus.Accepted);
        return true;
    }

    /// <summary>
    /// Explicitly rejects a pending incoming transfer offer.
    /// </summary>
    public async Task<bool> RejectOfferAsync(ulong transferId)
    {
        if (_disposed) return false;
        await _processingLock.WaitAsync();
        try
        {
            if (_activeTransfers.TryRemove(transferId, out var state))
            {
                OnLog?.Invoke($"[RECEIVER:REJECTED] Transfer {transferId:x16} rejected by user.");
                await SendResponseAsync(transferId, FileTransferProtocol.ResponseStatus.RejectedByUser);
                state.Dispose();
                return true;
            }
            return false;
        }
        finally
        {
            _processingLock.Release();
        }
    }

    private async Task HandleDataAsync(FileTransferProtocol.Header header, ReadOnlyMemory<byte> payload)
    {
        // If transfer state is missing (e.g. client restart), immediately send FRFT_CANCEL
        if (!_activeTransfers.TryGetValue(header.TransferId, out var state))
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Data packet received for unknown TransferId {header.TransferId:x16}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            return;
        }

        // Must be approved by user before accepting data
        if (!state.IsUserApproved || state.TempFileStream == null || state.Hasher == null)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Data packet received before user approval for TransferId {header.TransferId:x16}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // Parse Data payload
        if (!FileTransferProtocol.TryParseData(payload.Span, out var data))
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Malformed Data payload for TransferId {header.TransferId:x16}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // 1. Strict chunk ordering validation
        if (data.ChunkIndex != state.NextExpectedChunkIndex)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Out of sequence chunk for TransferId {header.TransferId:x16}: expected {state.NextExpectedChunkIndex}, received {data.ChunkIndex}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // 2. Strict file offset validation
        if (data.FileOffset != state.TotalBytesReceived)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] File offset mismatch for TransferId {header.TransferId:x16}: expected {state.TotalBytesReceived}, received {data.FileOffset}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // 3. Chunk length field match
        if (data.ChunkLength != (uint)data.ChunkData.Length)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Chunk length field mismatch for TransferId {header.TransferId:x16}: header says {data.ChunkLength}, array is {data.ChunkData.Length}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // 4. File size boundary enforcement
        if (state.TotalBytesReceived + data.ChunkLength > state.FileSize)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Chunk data would exceed offered file size ({state.TotalBytesReceived + data.ChunkLength} > {state.FileSize}). Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // Write chunk data and update incremental hash
        try
        {
            await state.TempFileStream.WriteAsync(data.ChunkData);
            state.Hasher.AppendData(data.ChunkData);
            state.NextExpectedChunkIndex++;
            state.TotalBytesReceived += data.ChunkLength;
            state.LastActivity = DateTimeOffset.UtcNow;

            OnTransferProgress?.Invoke(new FileTransferProgressEventArgs(
                state.TransferId,
                state.SanitizedFileName,
                state.TotalBytesReceived,
                state.FileSize
            ));
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:ERROR] Disk write failure for TransferId {header.TransferId:x16}: {ex.Message}");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.StorageError);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(state.TransferId, state.SanitizedFileName, $"Disk write error: {ex.Message}"));
        }
    }

    private async Task HandleEofAsync(FileTransferProtocol.Header header, ReadOnlyMemory<byte> payload)
    {
        // If transfer state is missing, immediately send FRFT_CANCEL
        if (!_activeTransfers.TryGetValue(header.TransferId, out var state))
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] EOF received for unknown TransferId {header.TransferId:x16}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            return;
        }

        if (!state.IsUserApproved || state.TempFileStream == null || state.Hasher == null)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] EOF received for unapproved TransferId {header.TransferId:x16}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        if (!FileTransferProtocol.TryParseEof(payload.Span, out var eof))
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] Malformed EOF payload for TransferId {header.TransferId:x16}. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // 1. Strict EOF chunk count and total received bytes verification
        if (eof.TotalChunks != state.NextExpectedChunkIndex || state.TotalBytesReceived != state.FileSize)
        {
            OnLog?.Invoke($"[RECEIVER:CANCEL] EOF mismatch: expected {state.NextExpectedChunkIndex} chunks / {state.FileSize} bytes, got {eof.TotalChunks} chunks / {state.TotalBytesReceived} bytes. Sending Cancel.");
            await SendCancelAsync(header.TransferId, FileTransferProtocol.CancelReason.ProtocolViolation);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            return;
        }

        // 2. Flush and close temporary file stream before final hash and promotion
        try
        {
            await state.TempFileStream.FlushAsync();
            state.TempFileStream.Dispose();
            state.TempFileStream = null;
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:ERROR] Failed to flush temporary file: {ex.Message}");
            await SendAckAsync(header.TransferId, FileTransferProtocol.AckStatus.StorageError);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(state.TransferId, state.SanitizedFileName, $"File flush error: {ex.Message}"));
            return;
        }

        // 3. Verify SHA-256 integrity (computed vs Offer vs EOF)
        byte[] computedHash = state.Hasher.GetHashAndReset();
        state.Hasher.Dispose();
        state.Hasher = null;

        bool hashMatchesOffer = CryptographicOperations.FixedTimeEquals(computedHash, state.ExpectedSha256);
        bool hashMatchesEof = CryptographicOperations.FixedTimeEquals(computedHash, eof.FinalSha256);

        if (!hashMatchesOffer || !hashMatchesEof)
        {
            OnLog?.Invoke($"[RECEIVER:FAIL] SHA-256 hash mismatch for TransferId {header.TransferId:x16}! Computed: {Convert.ToHexString(computedHash)}, Expected: {Convert.ToHexString(state.ExpectedSha256)}");
            await SendAckAsync(header.TransferId, FileTransferProtocol.AckStatus.HashMismatch);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(state.TransferId, state.SanitizedFileName, "SHA-256 integrity check failed."));
            return;
        }

        // 4. Re-validate destination containment and reparse points immediately before file promotion
        if (FileTransferProtocol.IsReparsePointOrHasReparseAncestor(state.DestinationDirectory) ||
            !FileTransferProtocol.ValidateDestinationContainment(state.DestinationDirectory, state.SanitizedFileName, out _))
        {
            OnLog?.Invoke($"[RECEIVER:SECURITY] Destination containment or reparse ancestor check failed before file promotion.");
            await SendAckAsync(header.TransferId, FileTransferProtocol.AckStatus.StorageError);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(state.TransferId, state.SanitizedFileName, "Destination containment check failed before promotion."));
            return;
        }

        // 5. Filename collision resolution
        string finalPath;
        try
        {
            finalPath = ResolveUniqueDestinationPath(state.DestinationDirectory, state.SanitizedFileName);
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:ERROR] Filename collision resolution failed: {ex.Message}");
            await SendAckAsync(header.TransferId, FileTransferProtocol.AckStatus.StorageError);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(state.TransferId, state.SanitizedFileName, ex.Message));
            return;
        }

        // 6. Atomic promotion (File.Move with overwrite: false)
        try
        {
            File.Move(state.TempFilePath, finalPath, overwrite: false);
            state.IsCompleted = true; // Prevents deletion in Dispose()
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[RECEIVER:ERROR] Atomic file promotion to '{finalPath}' failed: {ex.Message}");
            await SendAckAsync(header.TransferId, FileTransferProtocol.AckStatus.StorageError);
            state.Dispose();
            _activeTransfers.TryRemove(header.TransferId, out _);
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(state.TransferId, state.SanitizedFileName, $"File move error: {ex.Message}"));
            return;
        }

        // 7. Acknowledge verified completion
        await SendAckAsync(header.TransferId, FileTransferProtocol.AckStatus.SuccessVerified);
        OnLog?.Invoke($"[RECEIVER:SUCCESS] Transfer {header.TransferId:x16} completed and verified. Saved to: {finalPath}");

        _activeTransfers.TryRemove(header.TransferId, out _);
        state.Dispose();

        OnTransferCompleted?.Invoke(new FileTransferCompletedEventArgs(
            header.TransferId,
            state.SanitizedFileName,
            finalPath,
            state.FileSize
        ));
    }

    private async Task HandleCancelAsync(FileTransferProtocol.Header header, ReadOnlyMemory<byte> payload)
    {
        FileTransferProtocol.CancelReason reason = FileTransferProtocol.CancelReason.UserCancelled;
        if (FileTransferProtocol.TryParseCancel(payload.Span, out var cancel))
        {
            reason = cancel.Reason;
        }

        if (_activeTransfers.TryRemove(header.TransferId, out var state))
        {
            OnLog?.Invoke($"[RECEIVER:CANCELLED] Transfer {header.TransferId:x16} cancelled by sender ({reason}).");
            state.Dispose();
            OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(header.TransferId, state.SanitizedFileName, $"Transfer cancelled by peer: {reason}"));
        }
    }

    /// <summary>
    /// Safely resolves a non-colliding destination file path.
    /// If "file.txt" exists, generates "file (1).txt", "file (2).txt", etc.
    /// Strictly verifies destination containment for each candidate name.
    /// </summary>
    public static string ResolveUniqueDestinationPath(string destinationDirectory, string safeFileName)
    {
        if (!FileTransferProtocol.ValidateDestinationContainment(destinationDirectory, safeFileName, out string initialFullPath))
        {
            throw new InvalidOperationException($"Initial destination path for '{safeFileName}' failed containment check.");
        }

        if (!File.Exists(initialFullPath))
        {
            return initialFullPath;
        }

        string nameWithoutExt = Path.GetFileNameWithoutExtension(safeFileName);
        string ext = Path.GetExtension(safeFileName);

        for (int i = 1; i <= 1000; i++)
        {
            string candidateName = string.IsNullOrEmpty(nameWithoutExt)
                ? $"{safeFileName} ({i})"
                : $"{nameWithoutExt} ({i}){ext}";

            if (!FileTransferProtocol.ValidateDestinationContainment(destinationDirectory, candidateName, out string fullPath))
            {
                throw new InvalidOperationException($"Candidate collision path '{candidateName}' failed containment check.");
            }

            if (!File.Exists(fullPath))
            {
                return fullPath;
            }
        }

        throw new IOException($"Could not resolve unique destination path for '{safeFileName}' after 1000 collision attempts.");
    }

    /// <summary>
    /// Explicitly cancels an active transfer from the Windows side and sends FRFT_CANCEL.
    /// </summary>
    public async Task<bool> CancelTransferAsync(ulong transferId, FileTransferProtocol.CancelReason reason = FileTransferProtocol.CancelReason.UserCancelled)
    {
        if (_disposed) return false;
        await _processingLock.WaitAsync();
        try
        {
            if (_activeTransfers.TryRemove(transferId, out var state))
            {
                OnLog?.Invoke($"[RECEIVER:CANCEL] Cancelling TransferId {transferId:x16} ({reason}).");
                await SendCancelAsync(transferId, reason);
                state.Dispose();
                OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(transferId, state.SanitizedFileName, $"Transfer cancelled: {reason}"));
                return true;
            }
            return false;
        }
        finally
        {
            _processingLock.Release();
        }
    }

    /// <summary>
    /// Cleans up all active transfers on IPC disconnect or shutdown.
    /// </summary>
    public void CancelAllTransfers(FileTransferProtocol.CancelReason reason)
    {
        _processingLock.Wait();
        try
        {
            CancelAllTransfersCore(reason);
        }
        finally
        {
            _processingLock.Release();
        }
    }

    private void CancelAllTransfersCore(FileTransferProtocol.CancelReason reason)
    {
        foreach (var kvp in _activeTransfers)
        {
            if (_activeTransfers.TryRemove(kvp.Key, out var state))
            {
                state.Dispose();
                OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(
                    kvp.Key,
                    state.SanitizedFileName,
                    $"Transfer aborted ({reason})."
                ));
            }
        }
    }

    /// <summary>
    /// Enforces bounded pending-offer and active-transfer inactivity timeouts.
    /// Returns the number of expired transfers cleaned up.
    /// </summary>
    public async Task<int> EnforceTimeoutsAsync(DateTimeOffset? nowOverride = null)
    {
        if (_disposed || _activeTransfers.IsEmpty)
            return 0;

        await _processingLock.WaitAsync();
        try
        {
            if (_disposed || _activeTransfers.IsEmpty)
                return 0;

            DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
            int expiredCount = 0;

            foreach (var kvp in _activeTransfers)
            {
                var state = kvp.Value;
                bool isOfferExpired = !state.IsUserApproved && (now - state.StartTime) > PendingOfferTimeout;
                bool isTransferStalled = state.IsUserApproved && !state.IsCompleted && (now - state.LastActivity) > TransferInactivityTimeout;

                if (!isOfferExpired && !isTransferStalled)
                    continue;

                if (_activeTransfers.TryRemove(kvp.Key, out var removed))
                {
                    expiredCount++;
                    string timeoutKind = isOfferExpired ? "Pending offer approval timed out" : "Transfer inactivity timed out";
                    OnLog?.Invoke($"[RECEIVER:TIMEOUT] {timeoutKind} for TransferId {kvp.Key:x16}. Sending Cancel and cleaning up.");

                    try
                    {
                        await SendCancelAsync(kvp.Key, FileTransferProtocol.CancelReason.Timeout);
                    }
                    catch { }

                    removed.Dispose();
                    OnTransferFailed?.Invoke(new FileTransferFailedEventArgs(
                        kvp.Key,
                        removed.SanitizedFileName,
                        timeoutKind
                    ));
                }
            }

            return expiredCount;
        }
        finally
        {
            _processingLock.Release();
        }
    }

    public void HandleIpcDisconnected()
    {
        OnLog?.Invoke("[RECEIVER:IPC] IPC bridge disconnected. Aborting all active incoming transfers.");
        CancelAllTransfers(FileTransferProtocol.CancelReason.Timeout);
    }

    private Task<bool> SendResponseAsync(ulong transferId, FileTransferProtocol.ResponseStatus status)
    {
        byte[] packet = FileTransferProtocol.SerializeResponse(transferId, status);
        return _sendPacketAsync(packet);
    }

    private Task<bool> SendAckAsync(ulong transferId, FileTransferProtocol.AckStatus status)
    {
        byte[] packet = FileTransferProtocol.SerializeAck(transferId, status);
        return _sendPacketAsync(packet);
    }

    private Task<bool> SendCancelAsync(ulong transferId, FileTransferProtocol.CancelReason reason)
    {
        byte[] packet = FileTransferProtocol.SerializeCancel(transferId, reason);
        return _sendPacketAsync(packet);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _watchdogTimer.Dispose(); } catch { }
        _processingLock.Wait();
        try
        {
            CancelAllTransfersCore(FileTransferProtocol.CancelReason.UserCancelled);
        }
        finally
        {
            _processingLock.Release();
            _processingLock.Dispose();
        }
        GC.SuppressFinalize(this);
    }
}
