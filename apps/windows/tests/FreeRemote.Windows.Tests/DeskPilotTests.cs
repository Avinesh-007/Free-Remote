using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using FreeRemote.Windows.DeskPilot;
using FreeRemote.Windows.Input;

namespace FreeRemote.Windows.Tests;

public static class DeskPilotTests
{
    public static void RunAll(Func<string, Action, bool> runTest, Func<string, Func<Task>, bool> runAsyncTest)
    {
        runTest("DeskPilot B1: DPCR Packet Roundtrip, Size (<200B) & Malformed Bounds", () =>
        {
            string cmdJson = """{"v":1,"sid":"s1","tid":"t1","cid":"c1","seq":1,"op":"fs.list","args":{"path":"C:/Docs"}}""";
            byte[] pkt = DeskPilotProtocol.SerializePacket(DeskPilotProtocol.MsgType.CommandRequest, 1, 9, cmdJson);
            if (pkt.Length > 200)
                throw new Exception($"Expected compact packet <= 200 bytes, got {pkt.Length}");

            if (!DeskPilotProtocol.TryParsePacket(pkt, out var hdr, out string parsed))
                throw new Exception("Failed to parse valid DPCR packet");
            if (hdr.Sequence != 1 || hdr.SessionTag != 9 || hdr.MessageType != DeskPilotProtocol.MsgType.CommandRequest)
                throw new Exception("Header fields mismatch");

            byte[] badMagic = (byte[])pkt.Clone();
            badMagic[0] = (byte)'X';
            if (DeskPilotProtocol.TryParsePacket(badMagic, out _, out _))
                throw new Exception("Should reject bad DPCR magic");

            byte[] truncated = pkt[..^2];
            if (DeskPilotProtocol.TryParsePacket(truncated, out _, out _))
                throw new Exception("Should reject truncated DPCR packet");
        });

        runAsyncTest("DeskPilot C1: Tier1 Document Search, Read, Pure-C# PDF Export & Verify", async () =>
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), $"dp_test_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempRoot);
            try
            {
                string doc1 = Path.Combine(tempRoot, "project_alpha_notes.md");
                string doc2 = Path.Combine(tempRoot, "budget.xlsx");
                File.WriteAllText(doc1, "# Alpha\nMilestone deadlines: Q4 release approved.\nBudget total: $42,000.");
                CreateMinimalXlsx(doc2, ["Sheet1 revenue 150000", "Q4 forecast steady"]);

                var input = new InputInjectionService();
                string dbPath = Path.Combine(tempRoot, "journal.db");
                using var journal = new ExecutionJournal(dbPath);
                using var service = new DeskPilotService(null, input, journal, new[] { tempRoot });

                // 1. Search
                var searchHdr = MakeReqHeader(1);
                var searchResPkts = await service.ProcessIncomingAsync(searchHdr, JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-search", op = "fs.search", risk = "LOW",
                    args = new { root = tempRoot, query = "" }
                }));
                DeskPilotProtocol.TryParsePacket(searchResPkts[^1], out _, out string searchJson);
                using var searchDoc = JsonDocument.Parse(searchJson);
                if (searchDoc.RootElement.GetProperty("output").GetProperty("count").GetInt32() != 2)
                    throw new Exception("Expected 2 found documents");

                // 2. Read DOCX/XLSX
                var readPkts = await service.ProcessIncomingAsync(MakeReqHeader(2), JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-read-xlsx", op = "doc.read_document", risk = "LOW",
                    args = new { path = doc2 }
                }));
                DeskPilotProtocol.TryParsePacket(readPkts[^1], out _, out string readJson);
                if (!readJson.Contains("Sheet1 revenue 150000", StringComparison.Ordinal))
                    throw new Exception("Failed extracting real XLSX sharedStrings text");

                // 3. Export PDF
                string pdfOut = Path.Combine(tempRoot, "consolidated_report.pdf");
                var pdfPkts = await service.ProcessIncomingAsync(MakeReqHeader(3), JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-pdf", op = "doc.export_pdf", risk = "MEDIUM",
                    args = new { path = pdfOut, title = "Project Alpha Report", content = "Summary:\nBudget $42,000\nRevenue $150,000" }
                }));
                DeskPilotProtocol.TryParsePacket(pdfPkts[^1], out _, out string pdfJson);
                if (!pdfJson.Contains("\"SUCCEEDED\"", StringComparison.Ordinal))
                    throw new Exception($"PDF export failed: {pdfJson}");

                // 4. Independent Postcondition Verification
                var verPkts = await service.ProcessIncomingAsync(MakeReqHeader(4), JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-verify", op = "fs.verify_file", risk = "LOW",
                    args = new { path = pdfOut, minBytes = 200 }
                }));
                DeskPilotProtocol.TryParsePacket(verPkts[^1], out _, out string verJson);
                using var verDoc = JsonDocument.Parse(verJson);
                if (!verDoc.RootElement.GetProperty("output").GetProperty("verified").GetBoolean())
                    throw new Exception("Independent PDF postcondition verification failed");
            }
            finally
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        });

        runAsyncTest("DeskPilot C2: Tier1 Rejects Outside-Root Path Traversal & Tier2 Delta/Precondition", async () =>
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), $"dp_sec_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempRoot);
            try
            {
                var input = new InputInjectionService();
                var nodes = new List<UiaNodeSnapshot>
                {
                    new("btn:save", "Save", "ControlType.Button", "btnSave", null, true, false, 10, 20, 80, 30)
                };
                using var journal = new ExecutionJournal(Path.Combine(tempRoot, "journal.db"));
                using var service = new DeskPilotService(null, input, journal, new[] { tempRoot }, () => nodes);

                // Outside root blocked
                var outsidePkts = await service.ProcessIncomingAsync(MakeReqHeader(1), JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-outside", op = "fs.list", risk = "LOW",
                    args = new { path = Environment.GetFolderPath(Environment.SpecialFolder.System) }
                }));
                DeskPilotProtocol.TryParsePacket(outsidePkts[^1], out _, out string outsideJson);
                if (!outsideJson.Contains("PATH_DENIED", StringComparison.Ordinal))
                    throw new Exception($"Expected PATH_DENIED for system directory, got: {outsideJson}");

                // High risk rejected at Windows boundary without approvedByUser=true
                var highRiskPkts = await service.ProcessIncomingAsync(MakeReqHeader(2), JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-high", op = "fs.write_text", risk = "HIGH",
                    args = new { path = Path.Combine(tempRoot, "a.txt"), content = "x" }
                }));
                DeskPilotProtocol.TryParsePacket(highRiskPkts[^1], out _, out string highJson);
                if (!highJson.Contains("APPROVAL_REQUIRED", StringComparison.Ordinal))
                    throw new Exception($"Expected APPROVAL_REQUIRED, got: {highJson}");

                // Tier 2 UIA Delta & Precondition check
                var snap1 = await service.ProcessIncomingAsync(MakeReqHeader(3, DeskPilotProtocol.MsgType.StateSnapshotReq),
                    """{"sinceVersion":0}""");
                DeskPilotProtocol.TryParsePacket(snap1[^1], out _, out string snap1Json);
                using var d1 = JsonDocument.Parse(snap1Json);
                ulong sv1 = d1.RootElement.GetProperty("stateVersion").GetUInt64();

                // Second delta unchanged -> unchanged == true
                var snap2 = await service.ProcessIncomingAsync(MakeReqHeader(4, DeskPilotProtocol.MsgType.StateSnapshotReq),
                    JsonSerializer.Serialize(new { sinceVersion = sv1 }));
                DeskPilotProtocol.TryParsePacket(snap2[^1], out _, out string snap2Json);
                if (!snap2Json.Contains("\"unchanged\":true", StringComparison.Ordinal))
                    throw new Exception("Expected unchanged UIA delta");

                // Add node -> DELTA detects 1 addition and bumps stateVersion
                nodes.Add(new("txt:title", "Title", "ControlType.Edit", "txtTitle", "Hello", true, true, 10, 60, 200, 30));
                var snap3 = await service.ProcessIncomingAsync(MakeReqHeader(5, DeskPilotProtocol.MsgType.StateSnapshotReq),
                    JsonSerializer.Serialize(new { sinceVersion = sv1 }));
                DeskPilotProtocol.TryParsePacket(snap3[^1], out _, out string snap3Json);
                if (!snap3Json.Contains("txt:title", StringComparison.Ordinal))
                    throw new Exception("Expected txt:title in delta");

                // Stale expectedStateVersion fails precondition
                input.IsRemoteControlAllowed = true;
                var stalePkts = await service.ProcessIncomingAsync(MakeReqHeader(6), JsonSerializer.Serialize(new
                {
                    sid = "s1", tid = "t1", cid = "c-stale", op = "uia.invoke", risk = "MEDIUM",
                    pre = new { expectedStateVersion = sv1 },
                    args = new { name = "Save" }
                }));
                DeskPilotProtocol.TryParsePacket(stalePkts[^1], out _, out string staleJson);
                if (!staleJson.Contains("PRECONDITION_FAILED", StringComparison.Ordinal))
                    throw new Exception($"Expected PRECONDITION_FAILED on stale stateVersion, got: {staleJson}");
            }
            finally
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        });

        runAsyncTest("DeskPilot G1: WAL Crash Recovery, UNKNOWN_OUTCOME Guard & Deduplication", async () =>
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), $"dp_journal_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempRoot);
            try
            {
                string dbPath = Path.Combine(tempRoot, "wal_recovery.db");
                string outFile = Path.Combine(tempRoot, "once.txt");

                // Simulate unclean interruption while cmd-ambig was EXECUTING
                using (var j1 = new ExecutionJournal(dbPath))
                {
                    j1.RecordValidatedAndExecuting("cmd-ambig", "task-crash", "sess-1", 1, "fs.write_text", "{}", "MEDIUM", 1);
                }

                // Restart journal -> must mark cmd-ambig UNKNOWN_OUTCOME and refuse duplicate retry
                var input = new InputInjectionService();
                using (var service = new DeskPilotService(null, input, new ExecutionJournal(dbPath), new[] { tempRoot }))
                {
                    var rec = service.Journal.TryGetCommand("cmd-ambig");
                    if (rec == null || rec.Status != CommandLifecycleState.UNKNOWN_OUTCOME)
                        throw new Exception("Interrupted command must become UNKNOWN_OUTCOME on restart");

                    var retryPkts = await service.ProcessIncomingAsync(MakeReqHeader(1), JsonSerializer.Serialize(new
                    {
                        sid = "sess-1", tid = "task-crash", cid = "cmd-ambig", op = "fs.write_text", risk = "MEDIUM",
                        args = new { path = outFile, content = "must-not-run" }
                    }));
                    DeskPilotProtocol.TryParsePacket(retryPkts[^1], out _, out string retryJson);
                    if (!retryJson.Contains("RECONCILIATION_REQUIRED", StringComparison.Ordinal))
                        throw new Exception($"Ambiguous command should require reconciliation, got: {retryJson}");
                    if (File.Exists(outFile))
                        throw new Exception("File was written despite UNKNOWN_OUTCOME guard");

                    // Now execute a normal write command once, then resend same commandId -> cached receipt returned (0 extra executions)
                    var write1 = await service.ProcessIncomingAsync(MakeReqHeader(2), JsonSerializer.Serialize(new
                    {
                        sid = "sess-1", tid = "task-dedup", cid = "cmd-write-1", op = "fs.write_text", risk = "MEDIUM",
                        args = new { path = outFile, content = "hello", overwrite = false }
                    }));
                    DeskPilotProtocol.TryParsePacket(write1[^1], out _, out string w1Json);
                    if (!w1Json.Contains("\"SUCCEEDED\"", StringComparison.Ordinal))
                        throw new Exception($"First write failed: {w1Json}");

                    long beforeExecs = service.CommandsExecuted;
                    long beforeDups = service.DuplicatesPrevented;
                    var write2 = await service.ProcessIncomingAsync(MakeReqHeader(3), JsonSerializer.Serialize(new
                    {
                        sid = "sess-1", tid = "task-dedup", cid = "cmd-write-1", op = "fs.write_text", risk = "MEDIUM",
                        args = new { path = outFile, content = "hello", overwrite = false }
                    }));
                    if (service.CommandsExecuted != beforeExecs || service.DuplicatesPrevented != beforeDups + 1)
                        throw new Exception($"Duplicate command re-executed instead of returning cached journal receipt (execs {service.CommandsExecuted} vs {beforeExecs}, dups {service.DuplicatesPrevented} vs {beforeDups + 1})");
                }
            }
            finally
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        });

        runAsyncTest("DeskPilot B2: DeskPilotIpcClient Loopback FRAU/FRAK Auth & DPCR Roundtrip", async () =>
        {
            byte[] token = RandomNumberGenerator.GetBytes(32);
            string tokenFile = Path.Combine(Path.GetTempPath(), $"dp_ipc_{Guid.NewGuid():N}.token");
            File.WriteAllBytes(tokenFile, token);

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            using var client = new DeskPilotIpcClient(port, tokenFile);
            string tempRoot = Path.Combine(Path.GetTempPath(), $"dp_ipc_root_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempRoot);
            using var journal = new ExecutionJournal(Path.Combine(tempRoot, "journal.db"));
            using var service = new DeskPilotService(client, new InputInjectionService(), journal, new[] { tempRoot });

            var serverTask = Task.Run(async () =>
            {
                using var serverSock = await listener.AcceptTcpClientAsync();
                using var ns = serverSock.GetStream();
                byte[] hs = new byte[36];
                await ns.ReadExactlyAsync(hs);
                if (!hs.AsSpan(0, 4).SequenceEqual("FRAU"u8) || !hs.AsSpan(4, 32).SequenceEqual(token))
                    throw new Exception("Invalid FRAU token on server");
                await ns.WriteAsync("FRAK"u8.ToArray());
                await ns.FlushAsync();

                // Read automatic CapabilityRegister pushed on connect
                byte[] capHdr = new byte[DeskPilotProtocol.HeaderSize];
                await ns.ReadExactlyAsync(capHdr);
                if (!DeskPilotProtocol.TryParseHeader(capHdr, out var parsedCap) ||
                    parsedCap.MessageType != DeskPilotProtocol.MsgType.CapabilityRegister)
                    throw new Exception("Expected CapabilityRegister on connect");
                byte[] capBody = new byte[parsedCap.PayloadLength];
                await ns.ReadExactlyAsync(capBody);
                string capStr = Encoding.UTF8.GetString(capBody);
                if (!capStr.Contains("\"hasLocalAi\":false", StringComparison.Ordinal))
                    throw new Exception("CapabilityRegister missing hasLocalAi:false enforcement marker");

                // Send HeartbeatPing and expect HeartbeatPong
                byte[] ping = DeskPilotProtocol.SerializePacket(DeskPilotProtocol.MsgType.HeartbeatPing, 1, 5, """{"tsMs":12345}""");
                await ns.WriteAsync(ping);
                await ns.FlushAsync();

                byte[] pongHdr = new byte[DeskPilotProtocol.HeaderSize];
                await ns.ReadExactlyAsync(pongHdr);
                DeskPilotProtocol.TryParseHeader(pongHdr, out var parsedPong);
                if (parsedPong.MessageType != DeskPilotProtocol.MsgType.HeartbeatPong)
                    throw new Exception("Expected HeartbeatPong response");
                byte[] pongBody = new byte[parsedPong.PayloadLength];
                await ns.ReadExactlyAsync(pongBody);
            });

            client.StartAutoConnect();
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
            listener.Stop();
            try { File.Delete(tokenFile); Directory.Delete(tempRoot, true); } catch { }
        });

        runAsyncTest("DeskPilot Demo: PrepareCleanDemoWorkspace & Full End-to-End Pipeline", async () =>
        {
            string wsRoot = Path.Combine(Path.GetTempPath(), $"dp_demo_ws_{Guid.NewGuid():N}");
            try
            {
                string stalePdf = Path.Combine(wsRoot, "DeskPilot_Consolidated_Report_old.pdf");
                Directory.CreateDirectory(wsRoot);
                File.WriteAllText(stalePdf, "stale");

                string prepared = DemoWorkspaceManager.PrepareCleanDemoWorkspace(wsRoot);
                if (File.Exists(stalePdf))
                    throw new Exception("Reset must clear prior consolidated PDFs cleanly.");
                if (!File.Exists(Path.Combine(prepared, "Q4_Roadmap.md")) ||
                    !File.Exists(Path.Combine(prepared, "Budget_Allocation.csv")) ||
                    !File.Exists(Path.Combine(prepared, "Quarterly_Sales.xlsx")))
                    throw new Exception("Demo workspace starter files missing.");

                var input = new InputInjectionService();
                using var journal = new ExecutionJournal(Path.Combine(wsRoot, "demo_journal.db"));
                using var service = new DeskPilotService(null, input, journal, new[] { prepared });

                // Verify sys.info exposes demoWorkspace
                var sysPkts = await service.ProcessIncomingAsync(MakeReqHeader(1), JsonSerializer.Serialize(new
                {
                    sid = "s-demo", tid = "t-demo", cid = "demo-sys", op = "sys.info", risk = "LOW", args = new { }
                }));
                DeskPilotProtocol.TryParsePacket(sysPkts[^1], out _, out string sysJson);
                if (!sysJson.Contains("demoWorkspace", StringComparison.Ordinal))
                    throw new Exception($"sys.info missing demoWorkspace: {sysJson}");

                // List, search, read, export PDF, verify
                var listPkts = await service.ProcessIncomingAsync(MakeReqHeader(2), JsonSerializer.Serialize(new
                {
                    sid = "s-demo", tid = "t-demo", cid = "demo-list", op = "fs.list", risk = "LOW", args = new { path = prepared }
                }));
                DeskPilotProtocol.TryParsePacket(listPkts[^1], out _, out string listJson);
                if (!listJson.Contains("Quarterly_Sales.xlsx", StringComparison.Ordinal))
                    throw new Exception($"fs.list missing starter xlsx: {listJson}");

                string pdfTarget = Path.Combine(prepared, "DeskPilot_Consolidated_Report_demo.pdf");
                var pdfPkts = await service.ProcessIncomingAsync(MakeReqHeader(3), JsonSerializer.Serialize(new
                {
                    sid = "s-demo", tid = "t-demo", cid = "demo-pdf", op = "doc.export_pdf", risk = "MEDIUM",
                    args = new { path = pdfTarget, title = "Demo Report", content = "Roadmap + Budget + Sales consolidated." }
                }));
                DeskPilotProtocol.TryParsePacket(pdfPkts[^1], out _, out string pdfJson);
                if (!pdfJson.Contains("\"SUCCEEDED\"", StringComparison.Ordinal))
                    throw new Exception($"Demo PDF export failed: {pdfJson}");

                var verPkts = await service.ProcessIncomingAsync(MakeReqHeader(4), JsonSerializer.Serialize(new
                {
                    sid = "s-demo", tid = "t-demo", cid = "demo-verify", op = "fs.verify_file", risk = "LOW",
                    args = new { path = pdfTarget, minBytes = 150 }
                }));
                DeskPilotProtocol.TryParsePacket(verPkts[^1], out _, out string verJson);
                if (!verJson.Contains("\"verified\":true", StringComparison.Ordinal))
                    throw new Exception($"Demo PDF independent verification failed: {verJson}");
            }
            finally
            {
                try { Directory.Delete(wsRoot, true); } catch { }
            }
        });
    }

    private static DeskPilotProtocol.DpcrHeader MakeReqHeader(
        ulong seq,
        DeskPilotProtocol.MsgType type = DeskPilotProtocol.MsgType.CommandRequest) =>
        new(DeskPilotProtocol.ProtocolVersion, type, 0, 0, seq, 1, 0);

    private static void CreateMinimalXlsx(string path, string[] sharedValues)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Create);

        var ss = zip.CreateEntry("xl/sharedStrings.xml");
        using (var w = new StreamWriter(ss.Open(), Encoding.UTF8))
        {
            w.Write("<sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
            foreach (string v in sharedValues)
                w.Write($"<si><t>{System.Security.SecurityElement.Escape(v)}</t></si>");
            w.Write("</sst>");
        }

        var sh = zip.CreateEntry("xl/worksheets/sheet1.xml");
        using (var w = new StreamWriter(sh.Open(), Encoding.UTF8))
        {
            w.Write("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>");
            for (int i = 0; i < sharedValues.Length; i++)
                w.Write($"<row r=\"{i + 1}\"><c r=\"A{i + 1}\" t=\"s\"><v>{i}</v></c></row>");
            w.Write("</sheetData></worksheet>");
        }
    }
}
