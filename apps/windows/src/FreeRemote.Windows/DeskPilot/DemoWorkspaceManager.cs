using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;

namespace FreeRemote.Windows.DeskPilot;

/// <summary>
/// Provisions and resets the dedicated DeskPilot demo workspace inside Documents\DeskPilotDemo
/// so judge demonstrations run repeatably from a clean state with zero pre-created output PDFs.
/// </summary>
public static class DemoWorkspaceManager
{
    public static string GetDefaultWorkspacePath()
    {
        string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (string.IsNullOrWhiteSpace(docs))
            docs = Path.GetTempPath();
        return Path.Combine(docs, "DeskPilotDemo");
    }

    public static string PrepareCleanDemoWorkspace(string? customWorkspacePath = null)
    {
        string workspace = Path.GetFullPath(customWorkspacePath ?? GetDefaultWorkspacePath());
        Directory.CreateDirectory(workspace);

        // Remove previously generated consolidated reports so demo runs start genuinely fresh
        foreach (string file in Directory.EnumerateFiles(workspace, "DeskPilot_Consolidated_Report*.pdf"))
        {
            try { File.Delete(file); } catch { }
        }

        WriteStarterFiles(workspace);
        return workspace;
    }

    private static void WriteStarterFiles(string workspace)
    {
        File.WriteAllText(
            Path.Combine(workspace, "Q4_Roadmap.md"),
            """
            # Q4 Product Roadmap - DeskPilot Milestone Review
            Owner: Systems Engineering
            Status: On Track (94% Complete)

            Key Deliverables:
            - Stream 6 DPCR command channel: < 200 byte structured framing
            - Windows UI Automation delta versioning & state preconditions
            - SQLite WAL crash-safe execution journal with reconciliation
            Risk Note: Physical NAT traversal requires DERP relay fallback metrics logging.
            """,
            Encoding.UTF8);

        File.WriteAllText(
            Path.Combine(workspace, "Budget_Allocation.csv"),
            """
            Department,AllocatedUSD,SpentUSD,VariancePct
            Engineering,120000,114500,-4.6
            CloudRelayInfra,18000,14200,-21.1
            QAAndTesting,35000,33900,-3.1
            SecurityAudit,25000,24800,-0.8
            """,
            Encoding.UTF8);

        File.WriteAllText(
            Path.Combine(workspace, "Engineering_Architecture.txt"),
            """
            DeskPilot Architectural Contract:
            1. Android holds the ONLY central AI orchestrator and task DAG planner.
            2. Windows acts strictly as an execution endpoint (Tier 1 Native, Tier 2 UIA, Tier 3 Visual).
            3. All sensitive actions enforce explicit human Risk Gate approval and owner permissions.
            """,
            Encoding.UTF8);

        CreateMinimalXlsx(
            Path.Combine(workspace, "Quarterly_Sales.xlsx"),
            [
                "RegionNorth 48200 USD (+12%)",
                "RegionSouth 39500 USD (+8%)",
                "EnterpriseSupport 61400 USD (+19%)",
                "TotalQuarterRevenue 149100 USD"
            ]);
    }

    private static void CreateMinimalXlsx(string path, string[] rows)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Create);

        var ct = zip.CreateEntry("[Content_Types].xml");
        using (var w = new StreamWriter(ct.Open(), Encoding.UTF8))
        {
            w.Write("""<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>""");
        }

        var ss = zip.CreateEntry("xl/sharedStrings.xml");
        using (var w = new StreamWriter(ss.Open(), Encoding.UTF8))
        {
            w.Write("""<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">""");
            foreach (string r in rows)
                w.Write($"<si><t>{System.Security.SecurityElement.Escape(r)}</t></si>");
            w.Write("</sst>");
        }

        var sh = zip.CreateEntry("xl/worksheets/sheet1.xml");
        using (var w = new StreamWriter(sh.Open(), Encoding.UTF8))
        {
            w.Write("""<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>""");
            for (int i = 0; i < rows.Length; i++)
                w.Write($"<row r=\"{i + 1}\"><c r=\"A{i + 1}\" t=\"s\"><v>{i}</v></c></row>");
            w.Write("</sheetData></worksheet>");
        }
    }
}
