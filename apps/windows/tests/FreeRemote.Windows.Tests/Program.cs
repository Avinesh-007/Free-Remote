using System;
using System.IO;
using System.Linq;
using System.Text;
using FreeRemote.Windows.FileTransfer;

namespace FreeRemote.Windows.Tests;

public static class Program
{
    private static int _testsPassed = 0;
    private static int _testsFailed = 0;

    public static int Main(string[] args)
    {
        Console.WriteLine("============================================================");
        Console.WriteLine("  FreeRemote & DeskPilot Windows Protocol & Execution Tests ");
        Console.WriteLine("============================================================");

        Console.WriteLine("\n--- Stage 1: Protocol & Security Tests ---");
        RunTest("1. Shared Constants & Magic", TestSharedConstants);
        RunTest("2. Transfer ID Generation & Non-Zero Validation", TestTransferIdGenerationAndValidation);
        RunTest("3. Transfer Direction Validation (Host & Client Roles)", TestTransferDirectionValidation);
        RunTest("4. Header Serialization & Parsing Roundtrip", TestHeaderSerializationAndParsingRoundtrip);
        RunTest("5. Header Malformed & Bounds Rejections", TestHeaderMalformedRejections);
        RunTest("6. Offer Packet Roundtrip & Parsing", TestOfferPacketRoundtripAndParsing);
        RunTest("7. Offer Bounds & Format Rejections", TestOfferRejections);
        RunTest("8. Zero-Byte File Offer Verification", TestZeroByteFileOffer);
        RunTest("9. Response Packet Roundtrip & Status Codes", TestResponsePacketRoundtripAndValidation);
        RunTest("10. Data Packet 64KB Roundtrip & Metadata Framing", TestDataPacketRoundtripAndValidation);
        RunTest("11. Data Packet Bounds & Chunk Length Rejections", TestDataPacketRejections);
        RunTest("12. EOF Packet Roundtrip & SHA-256 Framing", TestEofPacketRoundtripAndValidation);
        RunTest("13. ACK Packet Roundtrip & Status Codes", TestAckPacketRoundtripAndValidation);
        RunTest("14. Cancel Packet Roundtrip & Reasons", TestCancelPacketRoundtripAndValidation);
        RunTest("15. Unicode-Preserving Filename Sanitization", TestFilenameSanitization);
        RunTest("16. Windows Reserved Device Names Sanitization", TestWindowsReservedDeviceNamesSanitization);
        RunTest("17. Destination Containment & Anti-Traversal Checks", TestWindowsDestinationContainment);
        RunTest("18. Reparse Point Ancestor Validation", TestAncestorReparsePointCheck);
        RunTest("19. Drive-Root Destination Containment Regression (SEC-01)", TestWindowsDestinationContainmentDriveRoot);
        RunTest("20. C# Header Serialization Undefined PacketType Rejection (SEC-03)", TestSerializeHeaderRejectsUndefinedPacketType);
        RunTest("21. UTF-8 Safe Truncation Without Character Splitting or Replacement (SEC-04)", TestUtf8TruncationNeverSplitsMultibyteOrProducesReplacementChar);

        Console.WriteLine("\n--- Stage 3A: Windows File Receiving Pipeline Tests ---");
        RunTest("22. Stage 3A: Valid Offer Acceptance & Temp File Setup", FileReceiverTests.TestValidOfferAcceptance);
        RunTest("23. Stage 3A: Data Packet Without Active Offer (Immediate Cancel)", FileReceiverTests.TestDataPacketWithoutActiveOffer);
        RunTest("24. Stage 3A: Invalid Transfer ID & Duplicate Offer Rejection", FileReceiverTests.TestInvalidTransferIdAndDuplicateOffer);
        RunTest("25. Stage 3A: Invalid Chunk Index, Offset & Length Validation", FileReceiverTests.TestInvalidChunkIndexOffsetAndLength);
        RunTest("26. Stage 3A: Data Exceeding Offered File Size", FileReceiverTests.TestDataExceedingOfferedFileSize);
        RunTest("27. Stage 3A: Incorrect EOF Chunk Count Rejection", FileReceiverTests.TestIncorrectEofChunkCount);
        RunTest("28. Stage 3A: Incorrect SHA-256 Hash Mismatch & Cleanup", FileReceiverTests.TestIncorrectSha256);
        RunTest("29. Stage 3A: Successful Verified Completion & Atomic Move", FileReceiverTests.TestSuccessfulVerifiedCompletion);
        RunTest("30. Stage 3A: Destination Filename Conflict Resolution", FileReceiverTests.TestExistingDestinationFilenameConflictResolution);
        RunTest("31. Stage 3A: User Cancellation & Temp File Cleanup", FileReceiverTests.TestUserCancellation);
        RunTest("32. Stage 3A: IPC Disconnect During Transfer Cleanup", FileReceiverTests.TestIpcDisconnectDuringTransfer);
        RunTest("33. Stage 3A: Complete Cleanup of Temporary Part Files", FileReceiverTests.TestCleanupOfTemporaryFilesAfterFailure);
        RunTest("34. Stage 3A: Reparse-Point & Path Traversal Rejection", FileReceiverTests.TestReparsePointAndPathTraversalRejection);
        RunTest("35. Stage 3A: Windows Restart With Unknown Transfer State", FileReceiverTests.TestWindowsClientRestartUnknownTransferStateImmediateCancel);
        RunTest("36. Stage 3A: IPC Client Handshake (FRAU/FRAK) & Packet Exchange", FileReceiverTests.TestFileTransferIpcClientHandshakeAndCommunication);
        RunTest("37. Stage 3A: IPC Client Invalid Handshake Rejection", FileReceiverTests.TestFileTransferIpcClientInvalidTokenRejection);
        RunTest("38. Phase 0 (SEC-3A-01): Concurrent Offer Rejected Without Overwrite", FileReceiverTests.TestConcurrentOfferRejectedWithoutOverwritingPendingOrActiveState);
        RunTest("39. Phase 0 (SEC-3A-02): Truncated & Trailing Buffer Safe Rejection", FileReceiverTests.TestTruncatedAndTrailingPacketBufferSafeRejection);
        RunTest("40. Phase 0 (SEC-3A-03): Pending Offer & Stalled Transfer Timeouts", FileReceiverTests.TestPendingOfferAndStalledTransferTimeouts);
        RunTest("41. Phase 0 (Task 3): Capture IPC Client Auth (FRAU/FRAK) & Framing", FileReceiverTests.TestCaptureIpcClientAuthAndFraming);

        Console.WriteLine("\n--- DeskPilot Windows Execution Engine & WAL Journal Tests ---");
        DeskPilotTests.RunAll(
            (name, act) => { RunTest(name, act); return true; },
            (name, asyncAct) => { RunTest(name, () => asyncAct().GetAwaiter().GetResult()); return true; }
        );

        Console.WriteLine("============================================================");
        Console.WriteLine($"  Results: {_testsPassed} Passed, {_testsFailed} Failed (Total: {_testsPassed + _testsFailed})");
        Console.WriteLine("============================================================");

        return _testsFailed == 0 ? 0 : 1;
    }

    private static void RunTest(string name, Action testAction)
    {
        try
        {
            testAction();
            Console.WriteLine($"[PASS] {name}");
            _testsPassed++;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[FAIL] {name}: {ex.Message}");
            _testsFailed++;
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
            throw new Exception($"Assertion failed: {message}");
    }

    private static void AssertEqual<T>(T expected, T actual, string name)
    {
        if (!object.Equals(expected, actual))
            throw new Exception($"{name} mismatch: expected '{expected}', got '{actual}'");
    }

    private static void AssertSequenceEqual<T>(T[] expected, T[] actual, string name)
    {
        if (expected == null || actual == null || !expected.SequenceEqual(actual))
            throw new Exception($"{name} byte sequence mismatch.");
    }

    private static void TestSharedConstants()
    {
        AssertEqual(27, FileTransferProtocol.HeaderSize, "HeaderSize");
        AssertEqual(16, FileTransferProtocol.ChunkMetadataSize, "ChunkMetadataSize");
        AssertEqual(65536, FileTransferProtocol.MaxChunkDataSize, "MaxChunkDataSize");
        AssertEqual(65552, FileTransferProtocol.MaxDataPayloadSize, "MaxDataPayloadSize");
        AssertEqual(65579, FileTransferProtocol.MaxPacketSize, "MaxPacketSize");
        AssertEqual(2147483648L, FileTransferProtocol.MaxFileSize, "MaxFileSize");
        AssertEqual(255, FileTransferProtocol.MaxFileNameBytes, "MaxFileNameBytes");

        AssertSequenceEqual(new byte[] { (byte)'F', (byte)'R', (byte)'F', (byte)'T' }, FileTransferProtocol.Magic, "Magic");
        AssertEqual("FR_STREAM5_READY", Encoding.ASCII.GetString(FileTransferProtocol.Stream5Beacon), "Stream5Beacon");
        AssertEqual(32, FileTransferProtocol.EmptyFileSha256.Length, "EmptySha256Length");
        AssertEqual("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", FileTransferProtocol.EmptyFileSha256Hex, "EmptySha256Hex");
    }

    private static void TestTransferIdGenerationAndValidation()
    {
        Assert(!FileTransferProtocol.IsValidTransferId(0), "TransferId 0 must be invalid.");

        for (int i = 0; i < 50; i++)
        {
            ulong id = FileTransferProtocol.GenerateTransferId();
            Assert(FileTransferProtocol.IsValidTransferId(id), "Generated ID must be valid.");
            Assert(id != 0, "Generated ID must not be zero.");
        }
    }

    private static void TestTransferDirectionValidation()
    {
        // Windows Host role: outgoing must be HostToClient (2), incoming must be ClientToHost (1)
        Assert(FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.HostToClient, isHost: true, isOutgoing: true), "Host outgoing HostToClient valid");
        Assert(!FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.ClientToHost, isHost: true, isOutgoing: true), "Host outgoing ClientToHost invalid");
        Assert(FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.ClientToHost, isHost: true, isOutgoing: false), "Host incoming ClientToHost valid");
        Assert(!FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.HostToClient, isHost: true, isOutgoing: false), "Host incoming HostToClient invalid");

        // Android Client role: outgoing must be ClientToHost (1), incoming must be HostToClient (2)
        Assert(FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.ClientToHost, isHost: false, isOutgoing: true), "Client outgoing ClientToHost valid");
        Assert(!FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.HostToClient, isHost: false, isOutgoing: true), "Client outgoing HostToClient invalid");
        Assert(FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.HostToClient, isHost: false, isOutgoing: false), "Client incoming HostToClient valid");
        Assert(!FileTransferProtocol.IsValidDirectionForPeer(FileTransferProtocol.TransferDirection.ClientToHost, isHost: false, isOutgoing: false), "Client incoming ClientToHost invalid");

        // Invalid enum values
        Assert(!FileTransferProtocol.IsValidDirectionForPeer((FileTransferProtocol.TransferDirection)0, isHost: true, isOutgoing: true), "Direction 0 invalid");
        Assert(!FileTransferProtocol.IsValidDirectionForPeer((FileTransferProtocol.TransferDirection)99, isHost: true, isOutgoing: true), "Direction 99 invalid");
    }

    private static void TestHeaderSerializationAndParsingRoundtrip()
    {
        ulong transferId = 0x8877665544332211UL;
        FileTransferProtocol.PacketType type = FileTransferProtocol.PacketType.Data;
        uint payloadLen = 2048;
        ulong timestamp = 1710000000000UL;

        byte[] headerBytes = FileTransferProtocol.SerializeHeader(transferId, type, payloadLen, timestamp);
        AssertEqual(FileTransferProtocol.HeaderSize, headerBytes.Length, "Header length");

        bool parsed = FileTransferProtocol.TryParseHeader(headerBytes, out var header);
        Assert(parsed, "Header should parse successfully");
        AssertEqual(transferId, header.TransferId, "Header TransferId");
        AssertEqual(type, header.Type, "Header Type");
        AssertEqual(payloadLen, header.PayloadLength, "Header PayloadLength");
        AssertEqual((ushort)0, header.Reserved, "Header Reserved");
        AssertEqual(timestamp, header.TimestampMs, "Header TimestampMs");
    }

    private static void TestHeaderMalformedRejections()
    {
        byte[] valid = FileTransferProtocol.SerializeHeader(100, FileTransferProtocol.PacketType.Data, 500);

        // Truncated buffer (< 27 bytes)
        Assert(!FileTransferProtocol.TryParseHeader(valid.AsSpan(0, 26), out _), "Buffer < 27 bytes rejected");

        // Invalid Magic
        byte[] badMagic = (byte[])valid.Clone();
        badMagic[0] = (byte)'Z';
        Assert(!FileTransferProtocol.TryParseHeader(badMagic, out _), "Invalid magic rejected");

        // TransferId == 0
        byte[] zeroId = (byte[])valid.Clone();
        Array.Clear(zeroId, 4, 8);
        Assert(!FileTransferProtocol.TryParseHeader(zeroId, out _), "TransferId 0 rejected");

        // Invalid PacketType (< 1 or > 6)
        byte[] badType = (byte[])valid.Clone();
        badType[12] = 0;
        Assert(!FileTransferProtocol.TryParseHeader(badType, out _), "PacketType 0 rejected");
        badType[12] = 7;
        Assert(!FileTransferProtocol.TryParseHeader(badType, out _), "PacketType 7 rejected");

        // PayloadLength > MaxDataPayloadSize (65,552)
        byte[] hugePayload = (byte[])valid.Clone();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(hugePayload.AsSpan(13, 4), 65553);
        Assert(!FileTransferProtocol.TryParseHeader(hugePayload, out _), "PayloadLen > 65552 rejected");

        // Non-zero Reserved field
        byte[] badReserved = (byte[])valid.Clone();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(badReserved.AsSpan(17, 2), 1);
        Assert(!FileTransferProtocol.TryParseHeader(badReserved, out _), "Reserved != 0 rejected");
    }

    private static void TestOfferPacketRoundtripAndParsing()
    {
        ulong transferId = 555;
        ulong fileSize = 50 * 1024 * 1024; // 50 MB
        FileTransferProtocol.TransferDirection direction = FileTransferProtocol.TransferDirection.ClientToHost;
        byte[] sha256 = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        string fileName = "Financial_Отчёт_测试_2026.pdf";

        byte[] packet = FileTransferProtocol.SerializeOffer(transferId, fileSize, direction, sha256, fileName);
        Assert(packet.Length >= FileTransferProtocol.HeaderSize + 44, "Offer packet size");

        Assert(FileTransferProtocol.TryParseHeader(packet, out var header), "Offer header parsed");
        AssertEqual(FileTransferProtocol.PacketType.Offer, header.Type, "Header type is Offer");

        ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);
        Assert(FileTransferProtocol.TryParseOffer(payload, out var offer), "Offer payload parsed");
        AssertEqual(fileSize, offer.FileSize, "Offer FileSize");
        AssertEqual(direction, offer.Direction, "Offer Direction");
        AssertSequenceEqual(sha256, offer.Sha256, "Offer SHA-256");
        AssertEqual(fileName, offer.FileName, "Offer FileName");
    }

    private static void TestOfferRejections()
    {
        ulong transferId = 123;
        byte[] sha256 = new byte[32];

        // File size > 2 GB
        try
        {
            FileTransferProtocol.SerializeOffer(transferId, 2147483649L, FileTransferProtocol.TransferDirection.ClientToHost, sha256, "huge.dat");
            Assert(false, "FileSize > 2 GB must throw on serialization.");
        }
        catch (ArgumentOutOfRangeException) { }

        // Corrupted payload parsing
        byte[] validPacket = FileTransferProtocol.SerializeOffer(transferId, 1024, FileTransferProtocol.TransferDirection.ClientToHost, sha256, "file.txt");
        ReadOnlySpan<byte> validPayload = validPacket.AsSpan(FileTransferProtocol.HeaderSize);

        // Truncated payload (< 44 bytes)
        Assert(!FileTransferProtocol.TryParseOffer(validPayload[..40], out _), "Truncated payload rejected");

        // Payload with length mismatch
        byte[] badPayload = validPayload.ToArray();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(badPayload.AsSpan(41, 2), 200);
        Assert(!FileTransferProtocol.TryParseOffer(badPayload, out _), "Length mismatch rejected");
    }

    private static void TestZeroByteFileOffer()
    {
        ulong transferId = 888;
        byte[] emptyHash = FileTransferProtocol.EmptyFileSha256;

        byte[] packet = FileTransferProtocol.SerializeOffer(transferId, 0, FileTransferProtocol.TransferDirection.ClientToHost, emptyHash, "empty.txt");
        ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);

        Assert(FileTransferProtocol.TryParseOffer(payload, out var offer), "Zero-byte offer should parse");
        AssertEqual(0UL, offer.FileSize, "Zero file size");
        AssertSequenceEqual(emptyHash, offer.Sha256, "Empty SHA-256 matches");

        // Corrupted 0-byte file with non-empty hash
        byte[] badHash = new byte[32];
        badHash[0] = 0xFF;
        byte[] badPacket = FileTransferProtocol.SerializeOffer(transferId, 0, FileTransferProtocol.TransferDirection.ClientToHost, badHash, "empty.txt");
        Assert(!FileTransferProtocol.TryParseOffer(badPacket.AsSpan(FileTransferProtocol.HeaderSize), out _), "Zero-byte offer with bad hash rejected");
    }

    private static void TestResponsePacketRoundtripAndValidation()
    {
        foreach (FileTransferProtocol.ResponseStatus status in Enum.GetValues<FileTransferProtocol.ResponseStatus>())
        {
            byte[] packet = FileTransferProtocol.SerializeResponse(777, status);
            AssertEqual(FileTransferProtocol.HeaderSize + 1, packet.Length, "Response packet length");

            Assert(FileTransferProtocol.TryParseHeader(packet, out var header), "Response header parsed");
            AssertEqual(FileTransferProtocol.PacketType.Response, header.Type, "Response type");
            AssertEqual(1U, header.PayloadLength, "Response payload length");

            ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);
            Assert(FileTransferProtocol.TryParseResponse(payload, out var response), "Response payload parsed");
            AssertEqual(status, response.Status, "Response status matches");
        }

        // Invalid response status
        Assert(!FileTransferProtocol.TryParseResponse(new byte[] { 0 }, out _), "Status 0 rejected");
        Assert(!FileTransferProtocol.TryParseResponse(new byte[] { 7 }, out _), "Status 7 rejected");
        Assert(!FileTransferProtocol.TryParseResponse(new byte[] { 1, 2 }, out _), "Payload length != 1 rejected");
    }

    private static void TestDataPacketRoundtripAndValidation()
    {
        ulong transferId = 999;
        uint chunkIndex = 12;
        ulong fileOffset = 786432;
        byte[] chunkData = new byte[65536]; // Exact 64 KB
        for (int i = 0; i < chunkData.Length; i++) chunkData[i] = (byte)(i & 0xFF);

        byte[] packet = FileTransferProtocol.SerializeData(transferId, chunkIndex, fileOffset, chunkData);
        AssertEqual(FileTransferProtocol.MaxPacketSize, packet.Length, "Max Data packet size 65,579");

        Assert(FileTransferProtocol.TryParseHeader(packet, out var header), "Data header parsed");
        AssertEqual(FileTransferProtocol.PacketType.Data, header.Type, "Data type");
        AssertEqual((uint)FileTransferProtocol.MaxDataPayloadSize, header.PayloadLength, "PayloadLength 65,552");

        ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);
        Assert(FileTransferProtocol.TryParseData(payload, out var data), "Data payload parsed");
        AssertEqual(chunkIndex, data.ChunkIndex, "ChunkIndex");
        AssertEqual(fileOffset, data.FileOffset, "FileOffset");
        AssertEqual(65536U, data.ChunkLength, "ChunkLength");
        AssertSequenceEqual(chunkData, data.ChunkData, "ChunkData");
    }

    private static void TestDataPacketRejections()
    {
        ulong transferId = 1;

        // Chunk length 0
        try
        {
            FileTransferProtocol.SerializeData(transferId, 0, 0, ReadOnlySpan<byte>.Empty);
            Assert(false, "Zero chunk length must throw");
        }
        catch (ArgumentOutOfRangeException) { }

        // Chunk length > 65536
        try
        {
            FileTransferProtocol.SerializeData(transferId, 0, 0, new byte[65537]);
            Assert(false, "Chunk length > 64 KB must throw");
        }
        catch (ArgumentOutOfRangeException) { }

        // Truncated payload during parsing
        byte[] validPacket = FileTransferProtocol.SerializeData(transferId, 0, 0, new byte[100]);
        ReadOnlySpan<byte> validPayload = validPacket.AsSpan(FileTransferProtocol.HeaderSize);
        Assert(!FileTransferProtocol.TryParseData(validPayload[..50], out _), "Truncated payload rejected");
    }

    private static void TestEofPacketRoundtripAndValidation()
    {
        ulong transferId = 444;
        uint totalChunks = 50;
        byte[] sha256 = Enumerable.Range(10, 32).Select(i => (byte)i).ToArray();

        byte[] packet = FileTransferProtocol.SerializeEof(transferId, totalChunks, sha256);
        AssertEqual(FileTransferProtocol.HeaderSize + 36, packet.Length, "EOF packet length");

        Assert(FileTransferProtocol.TryParseHeader(packet, out var header), "EOF header parsed");
        AssertEqual(FileTransferProtocol.PacketType.Eof, header.Type, "EOF type");

        ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);
        Assert(FileTransferProtocol.TryParseEof(payload, out var eof), "EOF payload parsed");
        AssertEqual(totalChunks, eof.TotalChunks, "TotalChunks");
        AssertSequenceEqual(sha256, eof.FinalSha256, "FinalSha256");

        // Payload length != 36
        Assert(!FileTransferProtocol.TryParseEof(new byte[35], out _), "Payload < 36 rejected");
        Assert(!FileTransferProtocol.TryParseEof(new byte[37], out _), "Payload > 36 rejected");
    }

    private static void TestAckPacketRoundtripAndValidation()
    {
        foreach (FileTransferProtocol.AckStatus status in Enum.GetValues<FileTransferProtocol.AckStatus>())
        {
            byte[] packet = FileTransferProtocol.SerializeAck(333, status);
            AssertEqual(FileTransferProtocol.HeaderSize + 1, packet.Length, "ACK packet length");

            Assert(FileTransferProtocol.TryParseHeader(packet, out var header), "ACK header parsed");
            AssertEqual(FileTransferProtocol.PacketType.Ack, header.Type, "ACK type");

            ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);
            Assert(FileTransferProtocol.TryParseAck(payload, out var ack), "ACK payload parsed");
            AssertEqual(status, ack.Status, "ACK status");
        }

        // Invalid status
        Assert(!FileTransferProtocol.TryParseAck(new byte[] { 0 }, out _), "Status 0 rejected");
        Assert(!FileTransferProtocol.TryParseAck(new byte[] { 4 }, out _), "Status 4 rejected");
    }

    private static void TestCancelPacketRoundtripAndValidation()
    {
        foreach (FileTransferProtocol.CancelReason reason in Enum.GetValues<FileTransferProtocol.CancelReason>())
        {
            byte[] packet = FileTransferProtocol.SerializeCancel(222, reason);
            AssertEqual(FileTransferProtocol.HeaderSize + 1, packet.Length, "Cancel packet length");

            Assert(FileTransferProtocol.TryParseHeader(packet, out var header), "Cancel header parsed");
            AssertEqual(FileTransferProtocol.PacketType.Cancel, header.Type, "Cancel type");

            ReadOnlySpan<byte> payload = packet.AsSpan(FileTransferProtocol.HeaderSize);
            Assert(FileTransferProtocol.TryParseCancel(payload, out var cancel), "Cancel payload parsed");
            AssertEqual(reason, cancel.Reason, "Cancel reason");
        }

        // Invalid reason
        Assert(!FileTransferProtocol.TryParseCancel(new byte[] { 0 }, out _), "Reason 0 rejected");
        Assert(!FileTransferProtocol.TryParseCancel(new byte[] { 5 }, out _), "Reason 5 rejected");
    }

    private static void TestFilenameSanitization()
    {
        // Simple valid filename
        AssertEqual("document.pdf", FileTransferProtocol.SanitizeFileName("document.pdf"), "Simple valid filename");

        // Unicode preservation
        AssertEqual("résumé.docx", FileTransferProtocol.SanitizeFileName("résumé.docx"), "French Unicode");
        AssertEqual("照片.png", FileTransferProtocol.SanitizeFileName("照片.png"), "Chinese Unicode");
        AssertEqual("Отчёт.xlsx", FileTransferProtocol.SanitizeFileName("Отчёт.xlsx"), "Cyrillic Unicode");
        AssertEqual("日本語のテスト.txt", FileTransferProtocol.SanitizeFileName("日本語のテスト.txt"), "Japanese Unicode");
        AssertEqual("مستند.pdf", FileTransferProtocol.SanitizeFileName("مستند.pdf"), "Arabic Unicode");

        // Path traversal stripped
        AssertEqual("evil.exe", FileTransferProtocol.SanitizeFileName("../../evil.exe"), "Unix traversal stripped");
        AssertEqual("cmd.exe", FileTransferProtocol.SanitizeFileName(@"..\..\Windows\System32\cmd.exe"), "Windows traversal stripped");
        AssertEqual("file.txt", FileTransferProtocol.SanitizeFileName("/var/log/file.txt"), "Rooted unix path stripped");

        // Alternate Data Streams neutralized
        AssertEqual("file.txt_hidden.exe", FileTransferProtocol.SanitizeFileName("file.txt:hidden.exe"), "ADS colon neutralized");

        // Trailing dots and spaces stripped
        AssertEqual("report.pdf", FileTransferProtocol.SanitizeFileName("report.pdf..."), "Trailing dots stripped");
        AssertEqual("test.txt", FileTransferProtocol.SanitizeFileName("test.txt   "), "Trailing spaces stripped");
        AssertEqual("data.csv", FileTransferProtocol.SanitizeFileName("data.csv. . . "), "Mixed trailing stripped");

        // Invalid characters replaced
        AssertEqual("bad_name_file_.txt", FileTransferProtocol.SanitizeFileName("bad<name>file*.txt"), "Invalid chars replaced");
        AssertEqual("test_pipe_quote_.doc", FileTransferProtocol.SanitizeFileName("test|pipe\"quote?.doc"), "Pipe and quotes replaced");

        // Control characters replaced
        AssertEqual("file__Name.txt", FileTransferProtocol.SanitizeFileName("file\u0000\u001FName.txt"), "Control chars replaced");

        // Fallbacks for empty / null
        AssertEqual("unnamed_file", FileTransferProtocol.SanitizeFileName(null), "Null fallback");
        AssertEqual("unnamed_file", FileTransferProtocol.SanitizeFileName(""), "Empty fallback");
        AssertEqual("unnamed_file", FileTransferProtocol.SanitizeFileName("   "), "Whitespace fallback");
        AssertEqual("unnamed_file", FileTransferProtocol.SanitizeFileName("..."), "Dots-only fallback");
        AssertEqual("unnamed_file", FileTransferProtocol.SanitizeFileName(@"/\/\"), "Slashes-only fallback");

        // Max 255 bytes truncation with extension preserved
        string longStem = new string('a', 300);
        string sanitizedLong = FileTransferProtocol.SanitizeFileName($"{longStem}.pdf");
        Assert(Encoding.UTF8.GetByteCount(sanitizedLong) <= 255, "Truncated length <= 255 bytes");
        Assert(sanitizedLong.EndsWith(".pdf"), "Extension preserved after truncation");
    }

    private static void TestWindowsReservedDeviceNamesSanitization()
    {
        AssertEqual("_CON", FileTransferProtocol.SanitizeFileName("CON"), "CON prefixed");
        AssertEqual("_con.txt", FileTransferProtocol.SanitizeFileName("con.txt"), "con.txt prefixed");
        AssertEqual("_PRN.pdf", FileTransferProtocol.SanitizeFileName("PRN.pdf"), "PRN.pdf prefixed");
        AssertEqual("_AUX", FileTransferProtocol.SanitizeFileName("AUX"), "AUX prefixed");
        AssertEqual("_nul.tar.gz", FileTransferProtocol.SanitizeFileName("nul.tar.gz"), "nul.tar.gz prefixed");
        AssertEqual("_COM1.log", FileTransferProtocol.SanitizeFileName("COM1.log"), "COM1.log prefixed");
        AssertEqual("_com9", FileTransferProtocol.SanitizeFileName("com9"), "com9 prefixed");
        AssertEqual("_lpt1.dat", FileTransferProtocol.SanitizeFileName("lpt1.dat"), "lpt1.dat prefixed");
        AssertEqual("_LPT9", FileTransferProtocol.SanitizeFileName("LPT9"), "LPT9 prefixed");
    }

    private static void TestWindowsDestinationContainment()
    {
        string tempBase = Path.Combine(Path.GetTempPath(), "FreeRemoteTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempBase);

        try
        {
            // Valid file inside destination
            bool valid = FileTransferProtocol.ValidateDestinationContainment(tempBase, "document.pdf", out string fullPath);
            Assert(valid, "Valid file must be approved");
            AssertEqual(Path.Combine(tempBase, "document.pdf"), fullPath, "FullPath matches destination");

            // Valid with sub-normalization
            Assert(FileTransferProtocol.ValidateDestinationContainment(tempBase, "document (1).pdf", out _), "Numbered candidate approved");

            // Traversal attempt (..)
            Assert(!FileTransferProtocol.ValidateDestinationContainment(tempBase, @"..\evil.exe", out _), "Traversal .. rejected");
            Assert(!FileTransferProtocol.ValidateDestinationContainment(tempBase, @"..\..\boot.ini", out _), "Deep traversal rejected");

            // Subdirectory path attempt
            Assert(!FileTransferProtocol.ValidateDestinationContainment(tempBase, @"subfolder\file.txt", out _), "Subfolder path rejected");
            Assert(!FileTransferProtocol.ValidateDestinationContainment(tempBase, @"a/b/c.pdf", out _), "Forward slash subfolder rejected");

            // Rooted path attempt
            Assert(!FileTransferProtocol.ValidateDestinationContainment(tempBase, @"C:\Windows\System32\evil.dll", out _), "Rooted path rejected");

            // Empty / null inputs
            Assert(!FileTransferProtocol.ValidateDestinationContainment("", "file.txt", out _), "Empty dest rejected");
            Assert(!FileTransferProtocol.ValidateDestinationContainment(tempBase, "", out _), "Empty file rejected");

            // Case insensitivity
            string lowerDest = tempBase.ToLowerInvariant();
            Assert(FileTransferProtocol.ValidateDestinationContainment(lowerDest, "CaseTest.pdf", out string casePath), "Case-insensitive directory match");
            Assert(casePath.EndsWith("CaseTest.pdf", StringComparison.OrdinalIgnoreCase), "Case candidate end matches");
        }
        finally
        {
            if (Directory.Exists(tempBase))
            {
                Directory.Delete(tempBase, true);
            }
        }
    }

    private static void TestAncestorReparsePointCheck()
    {
        // Normal temp directory has no reparse points
        string normalDir = Path.GetTempPath();
        Assert(!FileTransferProtocol.IsReparsePointOrHasReparseAncestor(normalDir), "Temp directory has no reparse ancestors");

        // Null / empty fails closed
        Assert(FileTransferProtocol.IsReparsePointOrHasReparseAncestor(""), "Empty path fails closed");
        Assert(FileTransferProtocol.IsReparsePointOrHasReparseAncestor(null!), "Null path fails closed");
    }

    private static void TestWindowsDestinationContainmentDriveRoot()
    {
        // Drive-root path (C:\) validation (SEC-01)
        bool valid = FileTransferProtocol.ValidateDestinationContainment(@"C:\", "document.pdf", out string fullPath);
        Assert(valid, "Drive root destination must approve valid candidate file");
        AssertEqual(@"C:\document.pdf", fullPath, "FullPath matches drive root destination");

        // Drive-root must still reject traversal
        Assert(!FileTransferProtocol.ValidateDestinationContainment(@"C:\", @"..\evil.exe", out _), "Drive root traversal rejected");
        Assert(!FileTransferProtocol.ValidateDestinationContainment(@"C:\", @"subfolder\file.txt", out _), "Drive root subfolder rejected");
        Assert(!FileTransferProtocol.ValidateDestinationContainment(@"C:\", @"C:\Windows\System32\evil.dll", out _), "Drive root foreign rooted path rejected");
    }

    private static void TestSerializeHeaderRejectsUndefinedPacketType()
    {
        // SEC-03: Undefined packet types must throw ArgumentOutOfRangeException
        try
        {
            FileTransferProtocol.SerializeHeader(100, (FileTransferProtocol.PacketType)0, 10);
            Assert(false, "PacketType 0 must throw on SerializeHeader");
        }
        catch (ArgumentOutOfRangeException) { }

        try
        {
            FileTransferProtocol.SerializeHeader(100, (FileTransferProtocol.PacketType)7, 10);
            Assert(false, "PacketType 7 must throw on SerializeHeader");
        }
        catch (ArgumentOutOfRangeException) { }

        try
        {
            FileTransferProtocol.SerializeHeader(100, (FileTransferProtocol.PacketType)255, 10);
            Assert(false, "PacketType 255 must throw on SerializeHeader");
        }
        catch (ArgumentOutOfRangeException) { }
    }

    private static void TestUtf8TruncationNeverSplitsMultibyteOrProducesReplacementChar()
    {
        // SEC-04: Chinese multibyte truncation
        string longChinese = string.Concat(Enumerable.Repeat("中文测试数据", 30));
        string sanitizedChinese = FileTransferProtocol.SanitizeFileName($"{longChinese}.txt");
        Assert(Encoding.UTF8.GetByteCount(sanitizedChinese) <= 255, "Chinese truncation <= 255 bytes");
        Assert(!sanitizedChinese.Contains('\uFFFD'), "No replacement characters in Chinese truncation");
        Assert(sanitizedChinese.EndsWith(".txt"), "Extension preserved in Chinese truncation");

        // SEC-04: Surrogate pairs (emojis) truncation
        string longEmojis = string.Concat(Enumerable.Repeat("🚀✨🎉", 30));
        string sanitizedEmojis = FileTransferProtocol.SanitizeFileName($"{longEmojis}.pdf");
        Assert(Encoding.UTF8.GetByteCount(sanitizedEmojis) <= 255, "Emoji truncation <= 255 bytes");
        Assert(!sanitizedEmojis.Contains('\uFFFD'), "No replacement characters in emoji truncation");
        Assert(sanitizedEmojis.EndsWith(".pdf"), "Extension preserved in emoji truncation");

        // SEC-04: Extremely long extension (> 255 bytes)
        string longExt = "file." + new string('a', 300);
        string sanitizedLongExt = FileTransferProtocol.SanitizeFileName(longExt);
        Assert(Encoding.UTF8.GetByteCount(sanitizedLongExt) <= 255, "Long extension truncation <= 255 bytes");
        Assert(!sanitizedLongExt.Contains('\uFFFD'), "No replacement characters in long extension truncation");
        Assert(!string.IsNullOrWhiteSpace(sanitizedLongExt), "Long extension produces non-empty name");

        // SEC-04: Truncated stem does not leave trailing spaces/dots before extension
        string trailingStem = new string('x', 240) + " . . .";
        string sanitizedTrailing = FileTransferProtocol.SanitizeFileName($"{trailingStem}.dat");
        Assert(Encoding.UTF8.GetByteCount(sanitizedTrailing) <= 255, "Trailing stem <= 255 bytes");
        Assert(!sanitizedTrailing.EndsWith(" .dat"), "No trailing space before extension");
        Assert(!sanitizedTrailing.EndsWith("..dat"), "No trailing dot before extension");

        // SEC-04: Truncation leading to Windows reserved device name
        string reservedCandidate = "con123." + new string('x', 251);
        string sanitizedReserved = FileTransferProtocol.SanitizeFileName(reservedCandidate);
        Assert(Encoding.UTF8.GetByteCount(sanitizedReserved) <= 255, "Reserved truncated <= 255 bytes");
        Assert(sanitizedReserved.StartsWith("_con.", StringComparison.OrdinalIgnoreCase), "Reserved name safely prefixed");
    }
}
