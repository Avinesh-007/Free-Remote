using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace FreeRemote.Windows.FileTransfer;

/// <summary>
/// FreeRemote File Transfer Protocol (FRFT) Definitions, Binary Packet Serializers,
/// Parsers, and Filesystem Security Helpers.
/// 
/// Common Header: Exactly 27 bytes, Little-Endian.
/// Layout:
///   Offset  Size  Type    Endianness  Field          Description
///   0..3    4B    ASCII   -           Magic          "FRFT" (0x46, 0x52, 0x46, 0x54)
///   4..11   8B    UInt64  Little      TransferId     Cryptographically random non-zero ID
///   12      1B    UInt8   -           PacketType     1=Offer, 2=Response, 3=Data, 4=Eof, 5=Ack, 6=Cancel
///   13..16  4B    UInt32  Little      PayloadLength  Payload byte count (0..65,552)
///   17..18  2B    UInt16  Little      Reserved       Must be 0x0000
///   19..26  8B    UInt64  Little      TimestampMs    Sender Unix epoch timestamp in ms
/// </summary>
public static class FileTransferProtocol
{
    public const int HeaderSize = 27;
    public const int ChunkMetadataSize = 16;
    public const int MaxChunkDataSize = 65536;        // 64 KB
    public const int MaxDataPayloadSize = 65552;      // 16 + 65536
    public const int MaxPacketSize = 65579;           // 27 + 65552
    public const long MaxFileSize = 2147483648L;      // 2 GB
    public const int MaxFileNameBytes = 255;

    public static readonly byte[] Magic = new byte[] { (byte)'F', (byte)'R', (byte)'F', (byte)'T' };
    public static readonly byte[] Stream5Beacon = Encoding.ASCII.GetBytes("FR_STREAM5_READY");

    public const string EmptyFileSha256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    public static readonly byte[] EmptyFileSha256 = Convert.FromHexString(EmptyFileSha256Hex);

    public enum PacketType : byte
    {
        Offer = 1,
        Response = 2,
        Data = 3,
        Eof = 4,
        Ack = 5,
        Cancel = 6
    }

    public enum TransferDirection : byte
    {
        ClientToHost = 1, // Android -> Windows
        HostToClient = 2  // Windows -> Android
    }

    public enum ResponseStatus : byte
    {
        Accepted = 1,
        RejectedByUser = 2,
        DisallowedByPolicy = 3,
        InsufficientDiskSpace = 4,
        BusyTransferInProgress = 5,
        InvalidMetadata = 6
    }

    public enum AckStatus : byte
    {
        SuccessVerified = 1,
        HashMismatch = 2,
        StorageError = 3
    }

    public enum CancelReason : byte
    {
        UserCancelled = 1,
        Timeout = 2,
        ProtocolViolation = 3,
        StorageError = 4
    }

    public readonly record struct Header(
        ulong TransferId,
        PacketType Type,
        uint PayloadLength,
        ushort Reserved,
        ulong TimestampMs
    );

    public readonly record struct OfferPayload(
        ulong FileSize,
        TransferDirection Direction,
        byte[] Sha256,
        string FileName
    );

    public readonly record struct ResponsePayload(
        ResponseStatus Status
    );

    public readonly record struct DataPayload(
        uint ChunkIndex,
        ulong FileOffset,
        uint ChunkLength,
        byte[] ChunkData
    );

    public readonly record struct EofPayload(
        uint TotalChunks,
        byte[] FinalSha256
    );

    public readonly record struct AckPayload(
        AckStatus Status
    );

    public readonly record struct CancelPayload(
        CancelReason Reason
    );

    private static readonly Regex ReservedWindowsDeviceRegex = new(
        @"^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// Generates a cryptographically secure, non-zero 64-bit Transfer ID.
    /// </summary>
    public static ulong GenerateTransferId()
    {
        Span<byte> bytes = stackalloc byte[8];
        while (true)
        {
            RandomNumberGenerator.Fill(bytes);
            ulong id = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
            if (id != 0)
            {
                return id;
            }
        }
    }

    /// <summary>
    /// Validates whether a Transfer ID is valid (non-zero).
    /// </summary>
    public static bool IsValidTransferId(ulong id) => id != 0;

    /// <summary>
    /// Validates the transfer direction based on peer role and transmission direction.
    /// </summary>
    public static bool IsValidDirectionForPeer(TransferDirection direction, bool isHost, bool isOutgoing)
    {
        if (direction != TransferDirection.ClientToHost && direction != TransferDirection.HostToClient)
            return false;

        if (isHost)
        {
            // Windows Host: outgoing offers must be HostToClient (2); incoming offers must be ClientToHost (1)
            return isOutgoing
                ? direction == TransferDirection.HostToClient
                : direction == TransferDirection.ClientToHost;
        }
        else
        {
            // Android Client: outgoing offers must be ClientToHost (1); incoming offers must be HostToClient (2)
            return isOutgoing
                ? direction == TransferDirection.ClientToHost
                : direction == TransferDirection.HostToClient;
        }
    }

    /// <summary>
    /// Attempts to parse and validate a 27-byte FRFT common header.
    /// </summary>
    public static bool TryParseHeader(ReadOnlySpan<byte> buffer, out Header header)
    {
        header = default;
        if (buffer.Length < HeaderSize)
            return false;

        // 1. Magic check "FRFT"
        if (buffer[0] != Magic[0] || buffer[1] != Magic[1] ||
            buffer[2] != Magic[2] || buffer[3] != Magic[3])
        {
            return false;
        }

        // 2. Decode Little-Endian fields
        ulong transferId = BinaryPrimitives.ReadUInt64LittleEndian(buffer[4..12]);
        if (transferId == 0)
            return false;

        byte typeRaw = buffer[12];
        if (typeRaw < (byte)PacketType.Offer || typeRaw > (byte)PacketType.Cancel)
            return false;

        uint payloadLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer[13..17]);
        if (payloadLength > MaxDataPayloadSize)
            return false;

        ushort reserved = BinaryPrimitives.ReadUInt16LittleEndian(buffer[17..19]);
        if (reserved != 0x0000)
            return false;

        ulong timestampMs = BinaryPrimitives.ReadUInt64LittleEndian(buffer[19..27]);

        header = new Header(transferId, (PacketType)typeRaw, payloadLength, reserved, timestampMs);
        return true;
    }

    /// <summary>
    /// Serializes a 27-byte FRFT common header into a newly allocated byte array.
    /// </summary>
    public static byte[] SerializeHeader(ulong transferId, PacketType type, uint payloadLength, ulong timestampMs = 0)
    {
        if (transferId == 0)
            throw new ArgumentException("TransferId must be non-zero.", nameof(transferId));
        if (payloadLength > MaxDataPayloadSize)
            throw new ArgumentOutOfRangeException(nameof(payloadLength), "PayloadLength exceeds maximum allowed.");
        if (type < PacketType.Offer || type > PacketType.Cancel)
            throw new ArgumentOutOfRangeException(nameof(type), $"Undefined PacketType: {type}");

        if (timestampMs == 0)
            timestampMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        byte[] packet = new byte[HeaderSize];
        Span<byte> span = packet.AsSpan();

        Magic.CopyTo(span[..4]);
        BinaryPrimitives.WriteUInt64LittleEndian(span[4..12], transferId);
        span[12] = (byte)type;
        BinaryPrimitives.WriteUInt32LittleEndian(span[13..17], payloadLength);
        BinaryPrimitives.WriteUInt16LittleEndian(span[17..19], 0x0000); // Reserved
        BinaryPrimitives.WriteUInt64LittleEndian(span[19..27], timestampMs);

        return packet;
    }

    /// <summary>
    /// Serializes an FRFT_OFFER packet (Header + Offer Payload).
    /// </summary>
    public static byte[] SerializeOffer(
        ulong transferId,
        ulong fileSize,
        TransferDirection direction,
        byte[] sha256,
        string fileName,
        ulong timestampMs = 0)
    {
        if (fileSize > (ulong)MaxFileSize)
            throw new ArgumentOutOfRangeException(nameof(fileSize), "FileSize exceeds 2 GB limit.");
        if (sha256 == null || sha256.Length != 32)
            throw new ArgumentException("SHA-256 digest must be exactly 32 bytes.", nameof(sha256));

        string sanitized = SanitizeFileName(fileName);
        byte[] fileNameBytes = Encoding.UTF8.GetBytes(sanitized);
        if (fileNameBytes.Length == 0 || fileNameBytes.Length > MaxFileNameBytes)
            throw new ArgumentException("Filename byte length must be between 1 and 255 bytes.", nameof(fileName));

        uint payloadLen = (uint)(8 + 1 + 32 + 2 + fileNameBytes.Length);
        byte[] packet = new byte[HeaderSize + payloadLen];
        Span<byte> span = packet.AsSpan();

        // Header
        SerializeHeader(transferId, PacketType.Offer, payloadLen, timestampMs).CopyTo(span[..HeaderSize]);

        // Payload
        int offset = HeaderSize;
        BinaryPrimitives.WriteUInt64LittleEndian(span[offset..(offset + 8)], fileSize);
        offset += 8;
        span[offset++] = (byte)direction;
        sha256.CopyTo(span[offset..(offset + 32)]);
        offset += 32;
        BinaryPrimitives.WriteUInt16LittleEndian(span[offset..(offset + 2)], (ushort)fileNameBytes.Length);
        offset += 2;
        fileNameBytes.CopyTo(span[offset..(offset + fileNameBytes.Length)]);

        return packet;
    }

    /// <summary>
    /// Attempts to parse an FRFT_OFFER payload.
    /// </summary>
    public static bool TryParseOffer(ReadOnlySpan<byte> payload, out OfferPayload offer)
    {
        offer = default;
        // Minimum payload: 8 (fileSize) + 1 (direction) + 32 (sha256) + 2 (nameLen) + 1 (min 1 byte name) = 44 bytes
        if (payload.Length < 44)
            return false;

        ulong fileSize = BinaryPrimitives.ReadUInt64LittleEndian(payload[0..8]);
        if (fileSize > (ulong)MaxFileSize)
            return false;

        byte directionRaw = payload[8];
        if (directionRaw != (byte)TransferDirection.ClientToHost && directionRaw != (byte)TransferDirection.HostToClient)
            return false;

        byte[] sha256 = payload[9..41].ToArray();

        ushort nameLen = BinaryPrimitives.ReadUInt16LittleEndian(payload[41..43]);
        if (nameLen == 0 || nameLen > MaxFileNameBytes || payload.Length != 43 + nameLen)
            return false;

        string rawName = Encoding.UTF8.GetString(payload[43..(43 + nameLen)]);
        string sanitized = SanitizeFileName(rawName);

        // Zero-byte file verification
        if (fileSize == 0 && !CryptographicOperations.FixedTimeEquals(sha256, EmptyFileSha256))
        {
            return false;
        }

        offer = new OfferPayload(fileSize, (TransferDirection)directionRaw, sha256, sanitized);
        return true;
    }

    /// <summary>
    /// Serializes an FRFT_RESPONSE packet (Header + Status).
    /// </summary>
    public static byte[] SerializeResponse(ulong transferId, ResponseStatus status, ulong timestampMs = 0)
    {
        byte[] packet = new byte[HeaderSize + 1];
        Span<byte> span = packet.AsSpan();

        SerializeHeader(transferId, PacketType.Response, 1, timestampMs).CopyTo(span[..HeaderSize]);
        span[HeaderSize] = (byte)status;
        return packet;
    }

    /// <summary>
    /// Attempts to parse an FRFT_RESPONSE payload.
    /// </summary>
    public static bool TryParseResponse(ReadOnlySpan<byte> payload, out ResponsePayload response)
    {
        response = default;
        if (payload.Length != 1)
            return false;

        byte statusRaw = payload[0];
        if (statusRaw < (byte)ResponseStatus.Accepted || statusRaw > (byte)ResponseStatus.InvalidMetadata)
            return false;

        response = new ResponsePayload((ResponseStatus)statusRaw);
        return true;
    }

    /// <summary>
    /// Serializes an FRFT_DATA packet (Header + Data Payload).
    /// </summary>
    public static byte[] SerializeData(
        ulong transferId,
        uint chunkIndex,
        ulong fileOffset,
        ReadOnlySpan<byte> chunkData,
        ulong timestampMs = 0)
    {
        if (chunkData.Length == 0 || chunkData.Length > MaxChunkDataSize)
            throw new ArgumentOutOfRangeException(nameof(chunkData), "Chunk data must be between 1 and 65,536 bytes.");

        uint payloadLen = (uint)(ChunkMetadataSize + chunkData.Length);
        byte[] packet = new byte[HeaderSize + payloadLen];
        Span<byte> span = packet.AsSpan();

        SerializeHeader(transferId, PacketType.Data, payloadLen, timestampMs).CopyTo(span[..HeaderSize]);

        int offset = HeaderSize;
        BinaryPrimitives.WriteUInt32LittleEndian(span[offset..(offset + 4)], chunkIndex);
        offset += 4;
        BinaryPrimitives.WriteUInt64LittleEndian(span[offset..(offset + 8)], fileOffset);
        offset += 8;
        BinaryPrimitives.WriteUInt32LittleEndian(span[offset..(offset + 4)], (uint)chunkData.Length);
        offset += 4;
        chunkData.CopyTo(span[offset..(offset + chunkData.Length)]);

        return packet;
    }

    /// <summary>
    /// Attempts to parse an FRFT_DATA payload.
    /// </summary>
    public static bool TryParseData(ReadOnlySpan<byte> payload, out DataPayload data)
    {
        data = default;
        if (payload.Length <= ChunkMetadataSize)
            return false;

        uint chunkIndex = BinaryPrimitives.ReadUInt32LittleEndian(payload[0..4]);
        ulong fileOffset = BinaryPrimitives.ReadUInt64LittleEndian(payload[4..12]);
        uint chunkLength = BinaryPrimitives.ReadUInt32LittleEndian(payload[12..16]);

        if (chunkLength == 0 || chunkLength > MaxChunkDataSize)
            return false;

        if (payload.Length != ChunkMetadataSize + chunkLength)
            return false;

        byte[] chunkBytes = payload[16..(16 + (int)chunkLength)].ToArray();
        data = new DataPayload(chunkIndex, fileOffset, chunkLength, chunkBytes);
        return true;
    }

    /// <summary>
    /// Serializes an FRFT_EOF packet (Header + EOF Payload).
    /// </summary>
    public static byte[] SerializeEof(ulong transferId, uint totalChunks, byte[] finalSha256, ulong timestampMs = 0)
    {
        if (finalSha256 == null || finalSha256.Length != 32)
            throw new ArgumentException("Final SHA-256 digest must be exactly 32 bytes.", nameof(finalSha256));

        byte[] packet = new byte[HeaderSize + 36];
        Span<byte> span = packet.AsSpan();

        SerializeHeader(transferId, PacketType.Eof, 36, timestampMs).CopyTo(span[..HeaderSize]);

        int offset = HeaderSize;
        BinaryPrimitives.WriteUInt32LittleEndian(span[offset..(offset + 4)], totalChunks);
        offset += 4;
        finalSha256.CopyTo(span[offset..(offset + 32)]);

        return packet;
    }

    /// <summary>
    /// Attempts to parse an FRFT_EOF payload.
    /// </summary>
    public static bool TryParseEof(ReadOnlySpan<byte> payload, out EofPayload eof)
    {
        eof = default;
        if (payload.Length != 36)
            return false;

        uint totalChunks = BinaryPrimitives.ReadUInt32LittleEndian(payload[0..4]);
        byte[] finalSha256 = payload[4..36].ToArray();

        eof = new EofPayload(totalChunks, finalSha256);
        return true;
    }

    /// <summary>
    /// Serializes an FRFT_ACK packet (Header + Ack Status).
    /// </summary>
    public static byte[] SerializeAck(ulong transferId, AckStatus status, ulong timestampMs = 0)
    {
        byte[] packet = new byte[HeaderSize + 1];
        Span<byte> span = packet.AsSpan();

        SerializeHeader(transferId, PacketType.Ack, 1, timestampMs).CopyTo(span[..HeaderSize]);
        span[HeaderSize] = (byte)status;
        return packet;
    }

    /// <summary>
    /// Attempts to parse an FRFT_ACK payload.
    /// </summary>
    public static bool TryParseAck(ReadOnlySpan<byte> payload, out AckPayload ack)
    {
        ack = default;
        if (payload.Length != 1)
            return false;

        byte statusRaw = payload[0];
        if (statusRaw < (byte)AckStatus.SuccessVerified || statusRaw > (byte)AckStatus.StorageError)
            return false;

        ack = new AckPayload((AckStatus)statusRaw);
        return true;
    }

    /// <summary>
    /// Serializes an FRFT_CANCEL packet (Header + Cancel Reason).
    /// </summary>
    public static byte[] SerializeCancel(ulong transferId, CancelReason reason, ulong timestampMs = 0)
    {
        byte[] packet = new byte[HeaderSize + 1];
        Span<byte> span = packet.AsSpan();

        SerializeHeader(transferId, PacketType.Cancel, 1, timestampMs).CopyTo(span[..HeaderSize]);
        span[HeaderSize] = (byte)reason;
        return packet;
    }

    /// <summary>
    /// Attempts to parse an FRFT_CANCEL payload.
    /// </summary>
    public static bool TryParseCancel(ReadOnlySpan<byte> payload, out CancelPayload cancel)
    {
        cancel = default;
        if (payload.Length != 1)
            return false;

        byte reasonRaw = payload[0];
        if (reasonRaw < (byte)CancelReason.UserCancelled || reasonRaw > (byte)CancelReason.StorageError)
            return false;

        cancel = new CancelPayload((CancelReason)reasonRaw);
        return true;
    }

    /// <summary>
    /// Unicode-preserving filename sanitizer.
    /// Strips directory components, neutralizes alternate data streams, strips trailing dots/spaces,
    /// prefixes Windows reserved device names, replaces invalid filesystem characters,
    /// and truncates to 255 UTF-8 bytes while preserving extension.
    /// </summary>
    public static string SanitizeFileName(string? rawFileName)
    {
        if (string.IsNullOrWhiteSpace(rawFileName))
            return "unnamed_file";

        // 1. Strip path components (both / and \)
        string name = rawFileName;
        int lastSlash = Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\'));
        if (lastSlash >= 0)
        {
            name = name[(lastSlash + 1)..];
        }

        // 2. Neutralize Alternate Data Streams (colon syntax) and invalid chars
        // Prohibited: < > : " / \ | ? * and ASCII control characters 0x00..0x1F, 0x7F
        StringBuilder sb = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            if (c < 0x20 || c == 0x7F || c == '<' || c == '>' || c == ':' || c == '"' ||
                c == '/' || c == '\\' || c == '|' || c == '?' || c == '*')
            {
                sb.Append('_');
            }
            else
            {
                sb.Append(c);
            }
        }
        name = sb.ToString();

        // 3. Strip trailing dots and spaces from whole filename
        while (name.Length > 0 && (name[^1] == '.' || name[^1] == ' '))
        {
            name = name[..^1];
        }

        if (string.IsNullOrWhiteSpace(name))
            return "unnamed_file";

        // Strip trailing dots and spaces from stem before extension (e.g. "file .pdf" -> "file.pdf")
        string rawExt = Path.GetExtension(name);
        if (!string.IsNullOrEmpty(rawExt))
        {
            string rawStem = Path.GetFileNameWithoutExtension(name);
            while (rawStem.Length > 0 && (rawStem[^1] == '.' || rawStem[^1] == ' '))
            {
                rawStem = rawStem[..^1];
            }
            if (string.IsNullOrEmpty(rawStem))
            {
                rawStem = "file";
            }
            name = rawStem + rawExt;
        }

        // 4. Handle Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
        if (ReservedWindowsDeviceRegex.IsMatch(name))
        {
            name = "_" + name;
        }

        // 5. Truncate to maximum 255 UTF-8 bytes while preserving file extension if possible
        if (Encoding.UTF8.GetByteCount(name) > MaxFileNameBytes)
        {
            string ext = Path.GetExtension(name);
            byte[] extBytes = Encoding.UTF8.GetBytes(ext);

            // If extension is reasonably sized (less than MaxFileNameBytes), preserve it and truncate stem
            if (!string.IsNullOrEmpty(ext) && extBytes.Length < MaxFileNameBytes)
            {
                int maxStemBytes = MaxFileNameBytes - extBytes.Length;
                string stem = Path.GetFileNameWithoutExtension(name);

                while (Encoding.UTF8.GetByteCount(stem) > maxStemBytes && stem.Length > 0)
                {
                    stem = TrimLastCodePoint(stem);
                }

                // Strip any trailing dots or spaces from the truncated stem
                while (stem.Length > 0 && (stem[^1] == '.' || stem[^1] == ' '))
                {
                    stem = stem[..^1];
                }

                if (string.IsNullOrEmpty(stem))
                {
                    stem = "file";
                }

                name = stem + ext;
            }

            // If still over 255 bytes (e.g. extension alone was >= 255 bytes, or stem+ext exceeds),
            // truncate the entire name code-point by code-point
            while (Encoding.UTF8.GetByteCount(name) > MaxFileNameBytes && name.Length > 0)
            {
                name = TrimLastCodePoint(name);
            }

            // Strip any trailing dots and spaces exposed after truncation
            while (name.Length > 0 && (name[^1] == '.' || name[^1] == ' '))
            {
                name = name[..^1];
            }

            if (string.IsNullOrWhiteSpace(name))
            {
                name = "unnamed_file";
            }
        }

        // 6. Ensure Windows reserved device names are safely prefixed even after truncation
        if (ReservedWindowsDeviceRegex.IsMatch(name))
        {
            name = "_" + name;
            while (Encoding.UTF8.GetByteCount(name) > MaxFileNameBytes && name.Length > 1)
            {
                name = "_" + TrimLastCodePoint(name[1..]);
            }
        }

        return name;
    }

    /// <summary>
    /// Safely trims one complete Unicode code point from the end of a string,
    /// ensuring surrogate pairs are never split.
    /// </summary>
    private static string TrimLastCodePoint(string s)
    {
        if (string.IsNullOrEmpty(s))
            return string.Empty;

        if (s.Length >= 2 && char.IsLowSurrogate(s[^1]) && char.IsHighSurrogate(s[^2]))
        {
            return s[..^2];
        }

        return s[..^1];
    }

    /// <summary>
    /// Checks if a directory path or any of its ancestors is a reparse point (junction, symlink, or mount point).
    /// </summary>
    /// <remarks>
    /// SECURITY LIMITATION (TOCTOU Race Conditions):
    /// User-space path validation and reparse-point inspection cannot eliminate Time-of-Check to
    /// Time-of-Use (TOCTOU) race conditions if an untrusted concurrent process executing under the same user
    /// account modifies directories or replaces components with junctions/symlinks between validation and file creation.
    /// To mitigate this risk, callers in Stage 3 must:
    /// 1. Re-validate destination containment immediately before file creation and before file promotion.
    /// 2. Use exclusive file creation (FileMode.CreateNew, FileAccess.Write, FileShare.None) into an isolated temporary file.
    /// 3. Perform atomic promotion without overwrite (File.Move with overwrite: false).
    /// </remarks>
    public static bool IsReparsePointOrHasReparseAncestor(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
            return true; // Fail closed

        try
        {
            string fullPath = Path.GetFullPath(directoryPath);
            DirectoryInfo? current = new DirectoryInfo(fullPath);
            while (current != null)
            {
                if (current.Exists && (current.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
                current = current.Parent;
            }
            return false;
        }
        catch
        {
            return true; // Fail closed on access or path exceptions
        }
    }

    /// <summary>
    /// Strictly validates that candidateFileName resides directly inside destDir without traversal.
    /// Checks ancestor reparse points, ensures no path separators or escape sequences exist,
    /// and ensures exact directory containment including valid drive-root paths.
    /// </summary>
    /// <remarks>
    /// See <see cref="IsReparsePointOrHasReparseAncestor"/> for TOCTOU security limitations.
    /// </remarks>
    public static bool ValidateDestinationContainment(string destDir, string safeFileName, out string safeFullPath)
    {
        safeFullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(destDir) || string.IsNullOrWhiteSpace(safeFileName))
            return false;

        // candidateFileName must be a single filename: reject directory separators and traversal tokens immediately
        if (safeFileName.Contains('/') || safeFileName.Contains('\\') || safeFileName.Contains(".."))
            return false;

        try
        {
            // 1. Check for reparse points along ancestor chain
            if (IsReparsePointOrHasReparseAncestor(destDir))
                return false;

            // 2. Canonicalize destination directory with trailing separator
            string canonicalDestDir = Path.GetFullPath(destDir);
            if (!canonicalDestDir.EndsWith(Path.DirectorySeparatorChar))
            {
                canonicalDestDir += Path.DirectorySeparatorChar;
            }

            // 3. Resolve candidate target path
            string targetFullPath = Path.GetFullPath(Path.Combine(canonicalDestDir, safeFileName));

            // 4. Must be fully qualified
            if (!Path.IsPathFullyQualified(targetFullPath))
                return false;

            // 5. Must strictly reside in the approved destination directory (case-insensitive on Windows)
            // Normalize targetDir to always include trailing separator to match canonicalDestDir across root and subdirs
            string? targetDir = Path.GetDirectoryName(targetFullPath);
            if (string.IsNullOrEmpty(targetDir))
                return false;

            string normalizedTargetDir = targetDir.EndsWith(Path.DirectorySeparatorChar)
                ? targetDir
                : targetDir + Path.DirectorySeparatorChar;

            if (!string.Equals(normalizedTargetDir, canonicalDestDir, StringComparison.OrdinalIgnoreCase))
                return false;

            // 6. Comprehensive relative path containment check
            string relativePath = Path.GetRelativePath(canonicalDestDir, targetFullPath);
            if (relativePath.StartsWith("..", StringComparison.Ordinal) ||
                relativePath.Equals(".", StringComparison.Ordinal) ||
                relativePath.IndexOfAny(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }) != -1 ||
                Path.IsPathRooted(relativePath))
            {
                return false;
            }

            safeFullPath = targetFullPath;
            return true;
        }
        catch
        {
            return false; // Fail closed
        }
    }
}
