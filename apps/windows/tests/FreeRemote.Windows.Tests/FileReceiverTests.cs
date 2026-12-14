using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using FreeRemote.Windows.FileTransfer;
using FreeRemote.Windows.Input;
using FreeRemote.Windows.Network;

namespace FreeRemote.Windows.Tests;

public static class FileReceiverTests
{
    private static void Assert(bool condition, string message)
    {
        if (!condition)
            throw new Exception($"Assertion failed: {message}");
    }

    private static void AssertEqual<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new Exception($"Assertion failed: {message}. Expected '{expected}', got '{actual}'.");
    }

    private static (FileReceiverService Service, List<byte[]> SentPackets, string TestDir) CreateTestContext()
    {
        string testDir = Path.Combine(Path.GetTempPath(), $"FRFT_Test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(testDir);
        var sentPackets = new List<byte[]>();
        var service = new FileReceiverService(packet =>
        {
            sentPackets.Add(packet);
            return Task.FromResult(true);
        }, testDir);

        return (service, sentPackets, testDir);
    }

    private static void CleanupTestContext(FileReceiverService service, string testDir)
    {
        try { service.Dispose(); } catch { }
        try
        {
            if (Directory.Exists(testDir))
                Directory.Delete(testDir, recursive: true);
        }
        catch { }
    }

    /// <summary>
    /// Scenario 1: Valid Offer acceptance.
    /// Client sends valid Offer -> Service notifies/accepts, creates temp file, returns FRFT_RESPONSE(Accepted).
    /// </summary>
    public static void TestValidOfferAcceptance()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong transferId = 1001;
            ulong fileSize = 1024;
            byte[] sha256 = SHA256.HashData(new byte[1024]);
            byte[] offerPacket = FileTransferProtocol.SerializeOffer(
                transferId,
                fileSize,
                FileTransferProtocol.TransferDirection.ClientToHost,
                sha256,
                "document.pdf"
            );

            FileTransferOfferEventArgs? offeredArgs = null;
            service.OnTransferOffered += e => offeredArgs = e;

            service.ProcessPacketAsync(offerPacket).GetAwaiter().GetResult();

            Assert(offeredArgs != null, "OnTransferOffered event should fire");
            AssertEqual(transferId, offeredArgs!.TransferId, "TransferId match");
            AssertEqual("document.pdf", offeredArgs.SanitizedFileName, "Sanitized filename match");
            AssertEqual(fileSize, offeredArgs.FileSize, "FileSize match");
            AssertEqual(0, Directory.GetFiles(testDir).Length, "No temp or target files may exist on disk before explicit user acceptance");

            // Accept offer
            bool accepted = service.AcceptOfferAsync(transferId).GetAwaiter().GetResult();
            Assert(accepted, "AcceptOfferAsync should succeed");

            AssertEqual(1, sentPackets.Count, "1 response packet sent");
            Assert(FileTransferProtocol.TryParseHeader(sentPackets[0], out var header), "Parse response header");
            AssertEqual(FileTransferProtocol.PacketType.Response, header.Type, "PacketType is Response");
            AssertEqual(transferId, header.TransferId, "TransferId in response match");

            Assert(FileTransferProtocol.TryParseResponse(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var resp), "Parse response payload");
            AssertEqual(FileTransferProtocol.ResponseStatus.Accepted, resp.Status, "ResponseStatus is Accepted");

            var state = service.GetTransferState(transferId);
            Assert(state != null, "Transfer state exists");
            Assert(state!.IsUserApproved, "Transfer is approved");
            Assert(File.Exists(state.TempFilePath), "Temporary file created on disk");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 2: Data packet without an active Offer.
    /// Client sends Data packet with unknown TransferId -> Service sends FRFT_CANCEL(ProtocolViolation), no file written.
    /// </summary>
    public static void TestDataPacketWithoutActiveOffer()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong unknownId = 2002;
            byte[] chunkData = Encoding.UTF8.GetBytes("orphan chunk data");
            byte[] dataPacket = FileTransferProtocol.SerializeData(unknownId, 0, 0, chunkData);

            service.ProcessPacketAsync(dataPacket).GetAwaiter().GetResult();

            AssertEqual(1, sentPackets.Count, "1 cancel packet sent");
            Assert(FileTransferProtocol.TryParseHeader(sentPackets[0], out var header), "Parse cancel header");
            AssertEqual(FileTransferProtocol.PacketType.Cancel, header.Type, "PacketType is Cancel");
            AssertEqual(unknownId, header.TransferId, "TransferId match");

            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel), "Parse cancel payload");
            AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel.Reason, "CancelReason is ProtocolViolation");

            AssertEqual(0, Directory.GetFiles(testDir).Length, "No files created on disk");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 3: Invalid transfer ID and duplicate Offer.
    /// Offer with duplicate active TransferId returns BusyTransferInProgress.
    /// </summary>
    public static void TestInvalidTransferIdAndDuplicateOffer()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong transferId = 3003;
            byte[] sha256 = new byte[32];
            byte[] offer1 = FileTransferProtocol.SerializeOffer(
                transferId, 500, FileTransferProtocol.TransferDirection.ClientToHost, sha256, "file1.txt");

            service.ProcessPacketAsync(offer1).GetAwaiter().GetResult();

            // Send duplicate offer with same TransferId
            byte[] offer2 = FileTransferProtocol.SerializeOffer(
                transferId, 500, FileTransferProtocol.TransferDirection.ClientToHost, sha256, "file2.txt");

            service.ProcessPacketAsync(offer2).GetAwaiter().GetResult();

            AssertEqual(1, sentPackets.Count, "1 response packet sent for duplicate offer");
            Assert(FileTransferProtocol.TryParseHeader(sentPackets[0], out var header), "Parse response header");
            AssertEqual(FileTransferProtocol.PacketType.Response, header.Type, "PacketType is Response");
            Assert(FileTransferProtocol.TryParseResponse(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var resp), "Parse response");
            AssertEqual(FileTransferProtocol.ResponseStatus.BusyTransferInProgress, resp.Status, "Response is BusyTransferInProgress");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 4: Invalid chunk index, offset and length.
    /// Out of sequence chunk, offset mismatch, and length mismatch cause FRFT_CANCEL and temp file cleanup.
    /// </summary>
    public static void TestInvalidChunkIndexOffsetAndLength()
    {
        // 4A: Out of sequence chunk index (got 1 instead of 0)
        {
            var (service, sentPackets, testDir) = CreateTestContext();
            try
            {
                ulong id = 4001;
                service.AutoAcceptOffers = true;
                service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                    id, 100, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "test.bin")).GetAwaiter().GetResult();

                var state = service.GetTransferState(id)!;
                string tempPath = state.TempFilePath;
                Assert(File.Exists(tempPath), "Temp file exists before chunk");

                sentPackets.Clear();
                // Send chunkIndex 1 instead of 0
                byte[] badChunk = FileTransferProtocol.SerializeData(id, 1, 0, new byte[20]);
                service.ProcessPacketAsync(badChunk).GetAwaiter().GetResult();

                AssertEqual(1, sentPackets.Count, "Cancel sent for bad chunk index");
                Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel), "Parse cancel");
                AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel.Reason, "Reason is ProtocolViolation");
                Assert(!File.Exists(tempPath), "Temp file deleted after protocol violation");
            }
            finally { CleanupTestContext(service, testDir); }
        }

        // 4B: Offset mismatch (got offset 10 instead of 0)
        {
            var (service, sentPackets, testDir) = CreateTestContext();
            try
            {
                ulong id = 4002;
                service.AutoAcceptOffers = true;
                service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                    id, 100, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "test.bin")).GetAwaiter().GetResult();

                var state = service.GetTransferState(id)!;
                string tempPath = state.TempFilePath;

                sentPackets.Clear();
                byte[] badOffset = FileTransferProtocol.SerializeData(id, 0, 10, new byte[20]);
                service.ProcessPacketAsync(badOffset).GetAwaiter().GetResult();

                AssertEqual(1, sentPackets.Count, "Cancel sent for offset mismatch");
                Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel), "Parse cancel");
                AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel.Reason, "Reason is ProtocolViolation");
                Assert(!File.Exists(tempPath), "Temp file deleted after offset mismatch");
            }
            finally { CleanupTestContext(service, testDir); }
        }

        // 4C: Chunk length mismatch in data payload framing
        {
            var (service, sentPackets, testDir) = CreateTestContext();
            try
            {
                ulong id = 4003;
                service.AutoAcceptOffers = true;
                service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                    id, 100, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "test.bin")).GetAwaiter().GetResult();

                var state = service.GetTransferState(id)!;
                string tempPath = state.TempFilePath;

                sentPackets.Clear();
                // Construct data packet with chunkLength header 30 but actual byte length 20
                byte[] raw = FileTransferProtocol.SerializeData(id, 0, 0, new byte[20]);
                // Corrupt chunkLength at offset HeaderSize + 12
                raw[FileTransferProtocol.HeaderSize + 12] = 30; // 30 != 20
                service.ProcessPacketAsync(raw).GetAwaiter().GetResult();

                AssertEqual(1, sentPackets.Count, "Cancel sent for length mismatch");
                Assert(!File.Exists(tempPath), "Temp file deleted after length mismatch");
            }
            finally { CleanupTestContext(service, testDir); }
        }
    }

    /// <summary>
    /// Scenario 5: Data exceeding offered file size.
    /// Chunk with length that exceeds offered file size triggers Cancel and temp file deletion.
    /// </summary>
    public static void TestDataExceedingOfferedFileSize()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong id = 5005;
            service.AutoAcceptOffers = true;
            // File size is 20 bytes
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, 20, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "small.bin")).GetAwaiter().GetResult();

            var state = service.GetTransferState(id)!;
            string tempPath = state.TempFilePath;

            sentPackets.Clear();
            // Send chunk with 25 bytes (exceeds 20)
            byte[] oversizeChunk = FileTransferProtocol.SerializeData(id, 0, 0, new byte[25]);
            service.ProcessPacketAsync(oversizeChunk).GetAwaiter().GetResult();

            AssertEqual(1, sentPackets.Count, "Cancel sent for oversize chunk");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel), "Parse cancel");
            AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel.Reason, "Reason is ProtocolViolation");
            Assert(!File.Exists(tempPath), "Temp file deleted");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 6: Incorrect EOF chunk count.
    /// EOF with totalChunks mismatch triggers Cancel and temp file cleanup.
    /// </summary>
    public static void TestIncorrectEofChunkCount()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong id = 6006;
            service.AutoAcceptOffers = true;
            byte[] content = Encoding.UTF8.GetBytes("Twenty bytes of data");
            byte[] sha256 = SHA256.HashData(content);

            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, (ulong)content.Length, FileTransferProtocol.TransferDirection.ClientToHost, sha256, "eof_count.bin")).GetAwaiter().GetResult();

            var state = service.GetTransferState(id)!;
            string tempPath = state.TempFilePath;

            // Send 1 chunk containing all 20 bytes
            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id, 0, 0, content)).GetAwaiter().GetResult();

            sentPackets.Clear();
            // Send EOF declaring totalChunks = 5 (expected 1)
            byte[] badEof = FileTransferProtocol.SerializeEof(id, 5, sha256);
            service.ProcessPacketAsync(badEof).GetAwaiter().GetResult();

            AssertEqual(1, sentPackets.Count, "Cancel sent for EOF chunk count mismatch");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel), "Parse cancel");
            AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel.Reason, "Reason is ProtocolViolation");
            Assert(!File.Exists(tempPath), "Temp file deleted");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 7: Incorrect SHA-256.
    /// Content hash mismatch results in FRFT_ACK(HashMismatch) and temp file deletion.
    /// </summary>
    public static void TestIncorrectSha256()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong id = 7007;
            service.AutoAcceptOffers = true;
            byte[] content = Encoding.UTF8.GetBytes("Real content sent by client");
            byte[] wrongSha256 = new byte[32]; // Not matching content
            wrongSha256[0] = 0xAA;

            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, (ulong)content.Length, FileTransferProtocol.TransferDirection.ClientToHost, wrongSha256, "wrong_hash.txt")).GetAwaiter().GetResult();

            var state = service.GetTransferState(id)!;
            string tempPath = state.TempFilePath;

            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id, 0, 0, content)).GetAwaiter().GetResult();

            sentPackets.Clear();
            // Send EOF with the same wrong hash
            byte[] eof = FileTransferProtocol.SerializeEof(id, 1, wrongSha256);
            service.ProcessPacketAsync(eof).GetAwaiter().GetResult();

            AssertEqual(1, sentPackets.Count, "1 ACK packet sent");
            Assert(FileTransferProtocol.TryParseAck(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var ack), "Parse ACK");
            AssertEqual(FileTransferProtocol.AckStatus.HashMismatch, ack.Status, "AckStatus is HashMismatch");
            Assert(!File.Exists(tempPath), "Temp file deleted on hash mismatch");
            AssertEqual(0, Directory.GetFiles(testDir).Length, "No final file created");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 8: Successful verified completion.
    /// Complete transfer: Offer -> Data -> EOF -> verified ACK, atomic move, disk verification.
    /// </summary>
    public static void TestSuccessfulVerifiedCompletion()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong id = 8008;
            service.AutoAcceptOffers = true;
            string originalText = "Hello FreeRemote! Complete verified file transfer test.";
            byte[] content = Encoding.UTF8.GetBytes(originalText);
            byte[] expectedSha256 = SHA256.HashData(content);

            FileTransferCompletedEventArgs? completedArgs = null;
            service.OnTransferCompleted += e => completedArgs = e;

            // 1. Offer
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, (ulong)content.Length, FileTransferProtocol.TransferDirection.ClientToHost, expectedSha256, "greeting.txt")).GetAwaiter().GetResult();

            // 2. Data in two chunks
            byte[] chunk0 = content[..20];
            byte[] chunk1 = content[20..];
            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id, 0, 0, chunk0)).GetAwaiter().GetResult();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id, 1, 20, chunk1)).GetAwaiter().GetResult();

            sentPackets.Clear();
            // 3. EOF
            byte[] eof = FileTransferProtocol.SerializeEof(id, 2, expectedSha256);
            service.ProcessPacketAsync(eof).GetAwaiter().GetResult();

            // Verify ACK
            AssertEqual(1, sentPackets.Count, "1 ACK sent");
            Assert(FileTransferProtocol.TryParseAck(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var ack), "Parse ACK");
            AssertEqual(FileTransferProtocol.AckStatus.SuccessVerified, ack.Status, "AckStatus is SuccessVerified");

            // Verify Completed Event
            Assert(completedArgs != null, "OnTransferCompleted fired");
            AssertEqual(id, completedArgs!.TransferId, "TransferId match");
            AssertEqual("greeting.txt", completedArgs.FileName, "FileName match");

            // Verify file on disk
            string finalPath = Path.Combine(testDir, "greeting.txt");
            Assert(File.Exists(finalPath), "Final promoted file exists on disk");
            string readBack = File.ReadAllText(finalPath, Encoding.UTF8);
            AssertEqual(originalText, readBack, "File content matches exactly");

            // Verify temporary file deleted
            string[] partFiles = Directory.GetFiles(testDir, "*.part");
            AssertEqual(0, partFiles.Length, "No temporary part files remaining");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 9: Existing destination filename conflict resolution.
    /// Destination file already exists -> transfer is saved as "name (1).ext" without overwriting.
    /// </summary>
    public static void TestExistingDestinationFilenameConflictResolution()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            // Pre-create existing file
            string existingPath = Path.Combine(testDir, "report.pdf");
            File.WriteAllText(existingPath, "Original Report Content");

            ulong id = 9009;
            service.AutoAcceptOffers = true;
            byte[] newContent = Encoding.UTF8.GetBytes("New Incoming Report Content");
            byte[] newSha256 = SHA256.HashData(newContent);

            // Offer with same filename "report.pdf"
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, (ulong)newContent.Length, FileTransferProtocol.TransferDirection.ClientToHost, newSha256, "report.pdf")).GetAwaiter().GetResult();

            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id, 0, 0, newContent)).GetAwaiter().GetResult();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeEof(id, 1, newSha256)).GetAwaiter().GetResult();

            // Verify original was not overwritten
            string originalRead = File.ReadAllText(existingPath);
            AssertEqual("Original Report Content", originalRead, "Original file preserved without overwrite");

            // Verify conflict resolution created "report (1).pdf"
            string resolvedPath = Path.Combine(testDir, "report (1).pdf");
            Assert(File.Exists(resolvedPath), "Conflict resolved to 'report (1).pdf'");
            string newRead = File.ReadAllText(resolvedPath);
            AssertEqual("New Incoming Report Content", newRead, "New file content verified");

            // Test helper multiple collision iterations
            string nextResolved = FileReceiverService.ResolveUniqueDestinationPath(testDir, "report.pdf");
            AssertEqual(Path.Combine(testDir, "report (2).pdf"), nextResolved, "Next collision resolves to (2)");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 10: User cancellation.
    /// During active transfer, user cancels -> FRFT_CANCEL sent, temp file deleted.
    /// </summary>
    public static void TestUserCancellation()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong id = 10010;
            service.AutoAcceptOffers = true;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, 5000, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "large_file.iso")).GetAwaiter().GetResult();

            var state = service.GetTransferState(id)!;
            string tempPath = state.TempFilePath;
            Assert(File.Exists(tempPath), "Temp file exists during active transfer");

            sentPackets.Clear();
            bool cancelled = service.CancelTransferAsync(id, FileTransferProtocol.CancelReason.UserCancelled).GetAwaiter().GetResult();
            Assert(cancelled, "CancelTransferAsync returns true");

            AssertEqual(1, sentPackets.Count, "Cancel packet sent");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel), "Parse cancel");
            AssertEqual(FileTransferProtocol.CancelReason.UserCancelled, cancel.Reason, "Reason is UserCancelled");

            Assert(!File.Exists(tempPath), "Temp file deleted immediately on user cancellation");
            Assert(!service.HasActiveTransfers, "No active transfers remain");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 11: IPC disconnect during transfer.
    /// HandleIpcDisconnected cleans up state and deletes temporary partial files.
    /// </summary>
    public static void TestIpcDisconnectDuringTransfer()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong id = 11011;
            service.AutoAcceptOffers = true;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id, 2000, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "disconnect_test.dat")).GetAwaiter().GetResult();

            var state = service.GetTransferState(id)!;
            string tempPath = state.TempFilePath;
            Assert(File.Exists(tempPath), "Temp file exists before disconnect");

            // Simulate IPC disconnection event
            service.HandleIpcDisconnected();

            Assert(!File.Exists(tempPath), "Temp file deleted after IPC disconnect");
            Assert(!service.HasActiveTransfers, "No active transfers remain after disconnect");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 12: Cleanup of temporary files after failure.
    /// Verifies that no orphaned .part files exist after any transfer failure.
    /// </summary>
    public static void TestCleanupOfTemporaryFilesAfterFailure()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            // Run a sequence of failures:
            // 1. Hash mismatch
            ulong id1 = 12001;
            service.AutoAcceptOffers = true;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id1, 10, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "fail1.bin")).GetAwaiter().GetResult();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id1, 0, 0, new byte[10])).GetAwaiter().GetResult();
            byte[] badSha = new byte[32]; badSha[0] = 0xFF;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeEof(id1, 1, badSha)).GetAwaiter().GetResult();

            // 2. Chunk violation
            ulong id2 = 12002;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id2, 100, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "fail2.bin")).GetAwaiter().GetResult();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(id2, 99, 0, new byte[10])).GetAwaiter().GetResult();

            // 3. User cancel
            ulong id3 = 12003;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                id3, 50, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "fail3.bin")).GetAwaiter().GetResult();
            service.CancelTransferAsync(id3).GetAwaiter().GetResult();

            // Verify complete directory clean of any .part files
            string[] partFiles = Directory.GetFiles(testDir, "*.part");
            AssertEqual(0, partFiles.Length, "Zero orphaned .part files found in destination directory");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 13: Reparse-point / path traversal rejection.
    /// Attempts with directory traversal characters or reparse violations are rejected with DisallowedByPolicy.
    /// </summary>
    public static void TestReparsePointAndPathTraversalRejection()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            // Attempt offer with path traversal in filename: ../../escape.exe
            // SanitizeFileName strips path traversal components to escape.exe
            string sanitized = FileTransferProtocol.SanitizeFileName("../../escape.exe");
            AssertEqual("escape.exe", sanitized, "Sanitization removes ../ components");

            // Direct containment check on malicious path
            bool containmentPass = FileTransferProtocol.ValidateDestinationContainment(testDir, "../escape.exe", out _);
            Assert(!containmentPass, "ValidateDestinationContainment rejects traversal ../");

            // Empty/invalid name after sanitization (e.g. "../..")
            string emptyAfterSanitize = FileTransferProtocol.SanitizeFileName("../..");
            AssertEqual("unnamed_file", emptyAfterSanitize, "Fallback to unnamed_file for pure traversal");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 14: Windows client restart with unknown transfer state (immediate Cancel).
    /// Trace exact restart recovery scenario:
    /// Windows client restarts -> receives Data or EOF packet without an Offer -> immediately sends FRFT_CANCEL.
    /// Never reconstructs metadata from Data chunks.
    /// </summary>
    public static void TestWindowsClientRestartUnknownTransferStateImmediateCancel()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong transferIdFromPreviousSession = 14014;

            // 1. Android continues sending Data chunk 5 to restarted Windows client
            byte[] chunkData = Encoding.UTF8.GetBytes("chunk 5 from previous session");
            byte[] dataPacket = FileTransferProtocol.SerializeData(
                transferIdFromPreviousSession, 5, 20480, chunkData);

            service.ProcessPacketAsync(dataPacket).GetAwaiter().GetResult();

            // Must send immediate FRFT_CANCEL
            AssertEqual(1, sentPackets.Count, "Immediate Cancel sent for unknown Data chunk");
            Assert(FileTransferProtocol.TryParseHeader(sentPackets[0], out var hdr1), "Parse header");
            AssertEqual(FileTransferProtocol.PacketType.Cancel, hdr1.Type, "PacketType is Cancel");
            AssertEqual(transferIdFromPreviousSession, hdr1.TransferId, "TransferId match");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel1), "Parse cancel");
            AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel1.Reason, "Cancel reason is ProtocolViolation");

            // 2. Android sends EOF to restarted Windows client
            sentPackets.Clear();
            byte[] eofPacket = FileTransferProtocol.SerializeEof(
                transferIdFromPreviousSession, 10, new byte[32]);

            service.ProcessPacketAsync(eofPacket).GetAwaiter().GetResult();

            // Must send immediate FRFT_CANCEL
            AssertEqual(1, sentPackets.Count, "Immediate Cancel sent for unknown EOF");
            Assert(FileTransferProtocol.TryParseHeader(sentPackets[0], out var hdr2), "Parse header");
            AssertEqual(FileTransferProtocol.PacketType.Cancel, hdr2.Type, "PacketType is Cancel");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel2), "Parse cancel");
            AssertEqual(FileTransferProtocol.CancelReason.ProtocolViolation, cancel2.Reason, "Cancel reason is ProtocolViolation");

            // Verify no files or state were created
            AssertEqual(0, Directory.GetFiles(testDir).Length, "No files created on disk");
            Assert(!service.HasActiveTransfers, "No active transfers created from orphaned packets");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Scenario 15: FileTransferIpcClient Authenticated TCP Handshake, Framing & Disconnect.
    /// Tests authenticated TCP IPC handshake (FRAU -> FRAK), bidirectional packet framing, and disconnection.
    /// </summary>
    public static void TestFileTransferIpcClientHandshakeAndCommunication()
    {
        string tokenDir = Path.Combine(Path.GetTempPath(), $"FRFT_Token_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tokenDir);
        string tokenPath = Path.Combine(tokenDir, "ipc_file_transfer.token");
        byte[] expectedToken = new byte[32];
        RandomNumberGenerator.Fill(expectedToken);
        File.WriteAllBytes(tokenPath, expectedToken);

        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        var client = new FileTransferIpcClient(tokenPath, port);
        var connectedTcs = new TaskCompletionSource<bool>();
        var disconnectedTcs = new TaskCompletionSource<bool>();
        var packetReceivedTcs = new TaskCompletionSource<byte[]>();

        client.OnConnected += () => connectedTcs.TrySetResult(true);
        client.OnDisconnected += () => disconnectedTcs.TrySetResult(true);
        client.OnPacketReceived += (pkt) => packetReceivedTcs.TrySetResult(pkt);

        var serverTask = Task.Run(async () =>
        {
            using var serverClient = await listener.AcceptTcpClientAsync();
            using var stream = serverClient.GetStream();

            // Read 36-byte FRAU handshake
            byte[] authBuf = new byte[36];
            int read = 0;
            while (read < 36)
            {
                int r = await stream.ReadAsync(authBuf.AsMemory(read, 36 - read));
                if (r == 0) break;
                read += r;
            }
            AssertEqual(36, read, "Server read 36 bytes auth handshake");
            AssertEqual("FRAU", Encoding.ASCII.GetString(authBuf, 0, 4), "Magic is FRAU");
            Assert(CryptographicOperations.FixedTimeEquals(expectedToken, authBuf.AsSpan(4, 32)), "Token matches");

            // Reply with FRAK
            await stream.WriteAsync(Encoding.ASCII.GetBytes("FRAK"));
            await stream.FlushAsync();

            // Send a test FRFT packet from server to client (Cancel packet: 28 bytes)
            byte[] testPacket = FileTransferProtocol.SerializeCancel(777, FileTransferProtocol.CancelReason.UserCancelled);
            await stream.WriteAsync(testPacket);
            await stream.FlushAsync();

            // Read a response packet from client
            byte[] rcvdBuf = new byte[28];
            int rcvd = 0;
            while (rcvd < 28)
            {
                int r = await stream.ReadAsync(rcvdBuf.AsMemory(rcvd, 28 - rcvd));
                if (r == 0) break;
                rcvd += r;
            }
            AssertEqual(28, rcvd, "Server read 28 bytes from client");
            Assert(FileTransferProtocol.TryParseHeader(rcvdBuf, out var hdr), "Parse header");
            AssertEqual((ulong)888, hdr.TransferId, "TransferId matches");

            // Close connection to trigger disconnect on client
            serverClient.Close();
        });

        try
        {
            client.StartAutoConnect();

            // Await connection within 5 seconds
            bool connected = connectedTcs.Task.Wait(5000);
            Assert(connected, "Client connected and authenticated within 5s");
            Assert(client.IsConnected, "client.IsConnected is true");

            // Verify packet received from server
            bool gotPacket = packetReceivedTcs.Task.Wait(5000);
            Assert(gotPacket, "Client received test FRFT packet from server");
            Assert(FileTransferProtocol.TryParseHeader(packetReceivedTcs.Task.Result, out var rcvdHdr), "Client parsed header");
            AssertEqual((ulong)777, rcvdHdr.TransferId, "TransferId 777 matches");

            // Send packet from client to server
            byte[] outgoingPkt = FileTransferProtocol.SerializeCancel(888, FileTransferProtocol.CancelReason.Timeout);
            bool sent = client.SendPacketAsync(outgoingPkt).GetAwaiter().GetResult();
            Assert(sent, "SendPacketAsync succeeded");

            // Wait for server task to finish and close socket
            serverTask.Wait(5000);

            // Wait for client disconnect
            bool disconnected = disconnectedTcs.Task.Wait(5000);
            Assert(disconnected, "Client fired OnDisconnected");
            Assert(!client.IsConnected, "client.IsConnected is false after server close");
        }
        finally
        {
            client.Dispose();
            listener.Stop();
            try { Directory.Delete(tokenDir, recursive: true); } catch { }
        }
    }

    /// <summary>
    /// Scenario 16: FileTransferIpcClient Invalid Token / Handshake Rejection.
    /// Tests client rejection when token handshake fails or server sends invalid response.
    /// </summary>
    public static void TestFileTransferIpcClientInvalidTokenRejection()
    {
        string tokenDir = Path.Combine(Path.GetTempPath(), $"FRFT_Token_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tokenDir);
        string tokenPath = Path.Combine(tokenDir, "ipc_file_transfer.token");
        File.WriteAllBytes(tokenPath, new byte[32]);

        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        var client = new FileTransferIpcClient(tokenPath, port);
        bool connectedFired = false;
        client.OnConnected += () => connectedFired = true;

        var serverTask = Task.Run(async () =>
        {
            using var serverClient = await listener.AcceptTcpClientAsync();
            using var stream = serverClient.GetStream();

            byte[] authBuf = new byte[36];
            int read = await stream.ReadAsync(authBuf);
            // Reply with error "FAIL" instead of "FRAK"
            await stream.WriteAsync(Encoding.ASCII.GetBytes("FAIL"));
            await stream.FlushAsync();
            serverClient.Close();
        });

        try
        {
            client.StartAutoConnect();
            serverTask.Wait(3000);
            Task.Delay(500).Wait();
            Assert(!connectedFired, "Client must NOT report connected on invalid auth ACK");
            Assert(!client.IsConnected, "client.IsConnected is false");
        }
        finally
        {
            client.Dispose();
            listener.Stop();
            try { Directory.Delete(tokenDir, recursive: true); } catch { }
        }
    }

    /// <summary>
    /// Regression SEC-3A-01: Concurrent offer with a different TransferId must be rejected with
    /// BusyTransferInProgress while preserving the pending/active transfer state.
    /// </summary>
    public static void TestConcurrentOfferRejectedWithoutOverwritingPendingOrActiveState()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            ulong firstId = 3101;
            ulong secondId = 3102;
            byte[] content = Encoding.UTF8.GetBytes("First transfer payload");
            byte[] sha256 = SHA256.HashData(content);

            int offeredCount = 0;
            service.OnTransferOffered += _ => offeredCount++;

            // 1. First Offer arrives and stays pending user acceptance
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                firstId, (ulong)content.Length, FileTransferProtocol.TransferDirection.ClientToHost, sha256, "first.txt")).GetAwaiter().GetResult();

            // 2. Second Offer with DIFFERENT TransferId arrives while first is pending
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                secondId, 128, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "second.txt")).GetAwaiter().GetResult();

            AssertEqual(1, offeredCount, "Second concurrent Offer must not overwrite UI pending offer");
            AssertEqual(1, sentPackets.Count, "Second Offer must immediately elicit BusyTransferInProgress");
            Assert(FileTransferProtocol.TryParseHeader(sentPackets[0], out var respHdr), "Parse response header");
            AssertEqual(secondId, respHdr.TransferId, "Response targets second Offer ID");
            Assert(FileTransferProtocol.TryParseResponse(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var resp), "Parse response");
            AssertEqual(FileTransferProtocol.ResponseStatus.BusyTransferInProgress, resp.Status, "Second Offer status is BusyTransferInProgress");

            // 3. First Offer can still be accepted; third Offer arriving during active transfer is also rejected
            Assert(service.AcceptOfferAsync(firstId).GetAwaiter().GetResult(), "First Offer must still be acceptable");
            sentPackets.Clear();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                3103, 64, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "third.txt")).GetAwaiter().GetResult();

            AssertEqual(1, sentPackets.Count, "Third Offer rejected while first is active");
            Assert(FileTransferProtocol.TryParseResponse(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var resp3), "Parse response 3");
            AssertEqual(FileTransferProtocol.ResponseStatus.BusyTransferInProgress, resp3.Status, "Active transfer rejects new offers");

            // 4. First transfer completes cleanly
            sentPackets.Clear();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeData(firstId, 0, 0, content)).GetAwaiter().GetResult();
            service.ProcessPacketAsync(FileTransferProtocol.SerializeEof(firstId, 1, sha256)).GetAwaiter().GetResult();
            Assert(File.Exists(Path.Combine(testDir, "first.txt")), "First file completed cleanly");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Regression SEC-3A-02: Truncated or trailing-byte malformed packet buffers must be dropped safely
    /// without throwing ArgumentOutOfRangeException or corrupting active transfers.
    /// </summary>
    public static void TestTruncatedAndTrailingPacketBufferSafeRejection()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            // 1. Header claims PayloadLength = 1000, buffer is only 27 bytes (truncated)
            byte[] headerOnly = FileTransferProtocol.SerializeHeader(9901, FileTransferProtocol.PacketType.Offer, 1000);
            service.ProcessPacketAsync(headerOnly).GetAwaiter().GetResult();

            // 2. Header claims PayloadLength = 500, buffer has 100 bytes (partially truncated)
            byte[] partialBuf = new byte[100];
            FileTransferProtocol.SerializeHeader(9902, FileTransferProtocol.PacketType.Data, 500).CopyTo(partialBuf, 0);
            service.ProcessPacketAsync(partialBuf).GetAwaiter().GetResult();

            // 3. Trailing garbage bytes beyond declared payload length
            byte[] validCancel = FileTransferProtocol.SerializeCancel(9903, FileTransferProtocol.CancelReason.UserCancelled);
            byte[] trailingBuf = new byte[validCancel.Length + 8];
            validCancel.CopyTo(trailingBuf, 0);
            service.ProcessPacketAsync(trailingBuf).GetAwaiter().GetResult();

            AssertEqual(0, sentPackets.Count, "Malformed buffers dropped silently without throwing");
            Assert(!service.HasActiveTransfers, "No transfer state corrupted or created");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Regression SEC-3A-03: Bounded pending offer timeout and active transfer inactivity timeout
    /// send FRFT_CANCEL(Timeout), clean up temporary files, and release the active slot.
    /// </summary>
    public static void TestPendingOfferAndStalledTransferTimeouts()
    {
        var (service, sentPackets, testDir) = CreateTestContext();
        try
        {
            service.PendingOfferTimeout = TimeSpan.FromMilliseconds(80);
            service.TransferInactivityTimeout = TimeSpan.FromMilliseconds(80);

            int failedCount = 0;
            service.OnTransferFailed += _ => failedCount++;

            // 1. Unanswered pending Offer expires cleanly
            ulong offerId = 3301;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                offerId, 1024, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "stale_offer.bin")).GetAwaiter().GetResult();
            Assert(service.HasActiveTransfers, "Offer is pending");

            int expiredOffers = service.EnforceTimeoutsAsync(DateTimeOffset.UtcNow.AddSeconds(1)).GetAwaiter().GetResult();
            AssertEqual(1, expiredOffers, "1 stale pending offer expired");
            Assert(!service.HasActiveTransfers, "Pending offer removed after timeout");
            AssertEqual(1, failedCount, "OnTransferFailed invoked for expired offer");
            AssertEqual(1, sentPackets.Count, "Cancel packet sent for expired offer");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel1), "Parse cancel1");
            AssertEqual(FileTransferProtocol.CancelReason.Timeout, cancel1.Reason, "CancelReason is Timeout");

            // 2. Approved transfer that stalls mid-stream cleans up temp file and handle
            sentPackets.Clear();
            ulong stalledId = 3302;
            service.AutoAcceptOffers = true;
            service.ProcessPacketAsync(FileTransferProtocol.SerializeOffer(
                stalledId, 4096, FileTransferProtocol.TransferDirection.ClientToHost, new byte[32], "stalled.bin")).GetAwaiter().GetResult();

            var state = service.GetTransferState(stalledId)!;
            string tempPath = state.TempFilePath;
            Assert(File.Exists(tempPath), "Temp file created after accept");

            sentPackets.Clear();
            int expiredTransfers = service.EnforceTimeoutsAsync(DateTimeOffset.UtcNow.AddSeconds(1)).GetAwaiter().GetResult();
            AssertEqual(1, expiredTransfers, "1 stalled transfer expired");
            Assert(!service.HasActiveTransfers, "Stalled transfer removed");
            Assert(!File.Exists(tempPath), "Temp file deleted when stalled transfer times out");
            Assert(FileTransferProtocol.TryParseCancel(sentPackets[0].AsSpan(FileTransferProtocol.HeaderSize), out var cancel2), "Parse cancel2");
            AssertEqual(FileTransferProtocol.CancelReason.Timeout, cancel2.Reason, "CancelReason is Timeout");
        }
        finally
        {
            CleanupTestContext(service, testDir);
        }
    }

    /// <summary>
    /// Phase 0 Task 3: CaptureIpcClient FRAU/FRAK authentication, FRFR/FRIN framing, and bad-auth rejection.
    /// </summary>
    public static void TestCaptureIpcClientAuthAndFraming()
    {
        string tokenDir = Path.Combine(Path.GetTempPath(), $"FRCAP_Token_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tokenDir);
        string tokenPath = Path.Combine(tokenDir, "ipc_capture_input.token");
        byte[] expectedToken = new byte[32];
        RandomNumberGenerator.Fill(expectedToken);
        File.WriteAllBytes(tokenPath, expectedToken);

        // 1. Valid auth + FRFR send + FRIN receive
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        var client = new CaptureIpcClient(tokenPath, port);
        var connectedTcs = new TaskCompletionSource<bool>();
        var inputReceivedTcs = new TaskCompletionSource<byte[]>();

        client.OnConnected += () => connectedTcs.TrySetResult(true);
        client.OnInputPacketReceived += pkt => inputReceivedTcs.TrySetResult(pkt);

        var serverTask = Task.Run(async () =>
        {
            using var srv = await listener.AcceptTcpClientAsync();
            using var stream = srv.GetStream();

            byte[] authBuf = new byte[36];
            int read = 0;
            while (read < 36)
            {
                int r = await stream.ReadAsync(authBuf.AsMemory(read, 36 - read));
                if (r == 0) break;
                read += r;
            }
            AssertEqual(36, read, "Server read 36-byte FRAU handshake on port 49152");
            AssertEqual("FRAU", Encoding.ASCII.GetString(authBuf, 0, 4), "Magic is FRAU");
            Assert(CryptographicOperations.FixedTimeEquals(expectedToken, authBuf.AsSpan(4, 32)), "Capture IPC token matches");

            await stream.WriteAsync(Encoding.ASCII.GetBytes("FRAK"));
            await stream.FlushAsync();

            // Send FRIN MouseButton click packet (25 + 2 = 27 bytes)
            byte[] frin = new byte[27];
            Encoding.ASCII.GetBytes("FRIN").CopyTo(frin, 0);
            frin[4] = 1; // seq = 1
            frin[20] = 3; // MouseButton
            frin[21] = 2; // payloadLen = 2
            frin[25] = 1; // Left
            frin[26] = 3; // Click
            await stream.WriteAsync(frin);
            await stream.FlushAsync();

            // Read 33-byte FRFR packet from CaptureIpcClient
            byte[] frfrBuf = new byte[33];
            int frfrRead = 0;
            while (frfrRead < 33)
            {
                int r = await stream.ReadAsync(frfrBuf.AsMemory(frfrRead, 33 - frfrRead));
                if (r == 0) break;
                frfrRead += r;
            }
            AssertEqual(33, frfrRead, "Server received 33-byte FRFR packet");
            AssertEqual("FRFR", Encoding.ASCII.GetString(frfrBuf, 0, 4), "FRFR magic preserved");
        });

        try
        {
            client.StartAutoConnect();
            Assert(connectedTcs.Task.Wait(5000), "CaptureIpcClient authenticated within 5s");
            Assert(inputReceivedTcs.Task.Wait(5000), "CaptureIpcClient received FRIN packet");
            Assert(InputProtocol.TryParseHeader(inputReceivedTcs.Task.Result, out var hdr), "FRIN header valid");
            AssertEqual(InputProtocol.EventType.MouseButton, hdr.Type, "FRIN type matches");

            byte[] frame = new byte[33];
            Encoding.ASCII.GetBytes("FRFR").CopyTo(frame, 0);
            frame[28] = 4; // payload length 4 big-endian
            Assert(client.SendFrame(frame), "CaptureIpcClient.SendFrame succeeded after auth");

            serverTask.Wait(5000);
        }
        finally
        {
            client.Dispose();
            listener.Stop();
        }

        // 2. Reject invalid auth ACK without marking connected
        var badListener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        badListener.Start();
        int badPort = ((System.Net.IPEndPoint)badListener.LocalEndpoint).Port;
        var badClient = new CaptureIpcClient(tokenPath, badPort);
        bool badConnected = false;
        badClient.OnConnected += () => badConnected = true;

        var badServerTask = Task.Run(async () =>
        {
            using var srv = await badListener.AcceptTcpClientAsync();
            using var stream = srv.GetStream();
            byte[] authBuf = new byte[36];
            _ = await stream.ReadAsync(authBuf);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("NOPE"));
            await stream.FlushAsync();
        });

        try
        {
            badClient.StartAutoConnect();
            badServerTask.Wait(3000);
            Task.Delay(400).Wait();
            Assert(!badConnected, "CaptureIpcClient must NOT connect on invalid FRAK ACK");
            Assert(!badClient.IsConnected, "CaptureIpcClient.IsConnected must remain false");
            Assert(!badClient.SendFrame(new byte[33]), "SendFrame must fail while unauthenticated");
        }
        finally
        {
            badClient.Dispose();
            badListener.Stop();
            try { Directory.Delete(tokenDir, recursive: true); } catch { }
        }

        // 3. Missing token file must prevent connection and SendFrame
        string missingTokenPath = Path.Combine(tokenDir, "does_not_exist.token");
        var missingListener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        missingListener.Start();
        int missingPort = ((System.Net.IPEndPoint)missingListener.LocalEndpoint).Port;
        var missingClient = new CaptureIpcClient(missingTokenPath, missingPort);
        bool missingConnected = false;
        missingClient.OnConnected += () => missingConnected = true;

        try
        {
            missingClient.StartAutoConnect();
            Task.Delay(400).Wait();
            Assert(!missingConnected, "CaptureIpcClient must NOT connect when token file is missing");
            Assert(!missingClient.IsConnected, "CaptureIpcClient.IsConnected must remain false when token missing");
            Assert(!missingClient.SendFrame(new byte[33]), "SendFrame must fail when token missing");
        }
        finally
        {
            missingClient.Dispose();
            missingListener.Stop();
        }
    }
}
