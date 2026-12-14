using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Xml.Linq;

namespace FreeRemote.Windows.DeskPilot;

public readonly record struct PdfVerificationResult(
    bool IsValid,
    long FileSizeBytes,
    int EstimatedPageCount,
    string ExtractedPreview,
    string? FailureReason
);

/// <summary>
/// Pure .NET PDF-1.4 writer and document content extractor (.txt, .md, .csv, .json, .docx, .xlsx, .pdf)
/// requiring zero external Office/COM installations.
/// </summary>
public static class PdfExportUtility
{
    private const int LinesPerPage = 44;
    private const int MaxCharsPerLine = 86;

    public static void ExportReportToPdf(string outputPath, string title, string bodyText)
    {
        if (string.IsNullOrWhiteSpace(outputPath))
            throw new ArgumentException("Output PDF path is required.", nameof(outputPath));

        string sanitizedTitle = string.IsNullOrWhiteSpace(title) ? "DeskPilot Report" : title.Trim();
        var wrappedLines = WrapText(bodyText ?? string.Empty, MaxCharsPerLine);
        if (wrappedLines.Count == 0)
            wrappedLines.Add("(Empty report body)");

        var pages = new List<List<string>>();
        for (int i = 0; i < wrappedLines.Count; i += LinesPerPage)
        {
            pages.Add(wrappedLines.Skip(i).Take(LinesPerPage).ToList());
        }

        // Write atomically to a sibling temp file then promote without overwriting unless pre-cleared
        string? parentDir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(parentDir))
            Directory.CreateDirectory(parentDir);

        string tempPath = Path.Combine(parentDir ?? ".", $".dp_pdf_{Guid.NewGuid():N}.tmp");
        try
        {
            byte[] pdfBytes = BuildPdfBytes(sanitizedTitle, pages);
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(pdfBytes, 0, pdfBytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tempPath, outputPath, overwrite: false);
        }
        catch
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            throw;
        }
    }

    public static PdfVerificationResult VerifyPdfIntegrity(string path)
    {
        if (!File.Exists(path))
            return new PdfVerificationResult(false, 0, 0, string.Empty, "File does not exist.");

        var info = new FileInfo(path);
        if (info.Length < 100)
            return new PdfVerificationResult(false, info.Length, 0, string.Empty, "PDF file is too small/corrupt.");

        byte[] bytes = File.ReadAllBytes(path);
        string ascii = Encoding.Latin1.GetString(bytes);
        if (!ascii.StartsWith("%PDF-1.", StringComparison.Ordinal))
            return new PdfVerificationResult(false, info.Length, 0, string.Empty, "Missing %PDF-1.x header.");

        if (!ascii.Contains("%%EOF", StringComparison.Ordinal))
            return new PdfVerificationResult(false, info.Length, 0, string.Empty, "Missing %%EOF trailer.");

        if (!ascii.Contains("/Type /Pages", StringComparison.Ordinal))
            return new PdfVerificationResult(false, info.Length, 0, string.Empty, "Missing /Pages object.");

        int pageCount = CountOccurrences(ascii, "/Type /Page\n") + CountOccurrences(ascii, "/Type /Page ");
        if (pageCount == 0)
            pageCount = 1;

        string preview = ExtractReadablePdfText(ascii, 400);
        return new PdfVerificationResult(true, info.Length, pageCount, preview, null);
    }

    public static string ExtractDocumentText(string path, int maxChars = 16_000)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        string raw = ext switch
        {
            ".docx" => ExtractDocxText(path),
            ".xlsx" => ExtractXlsxText(path),
            ".pdf" => ExtractReadablePdfText(Encoding.Latin1.GetString(File.ReadAllBytes(path)), maxChars),
            _ => File.ReadAllText(path, Encoding.UTF8)
        };

        if (raw.Length > maxChars)
            return raw[..maxChars] + "\n...[truncated]";
        return raw;
    }

    private static string ExtractDocxText(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Read);
        var entry = zip.GetEntry("word/document.xml");
        if (entry == null) return string.Empty;
        using var stream = entry.Open();
        var doc = XDocument.Load(stream);
        var sb = new StringBuilder();
        foreach (var p in doc.Descendants().Where(x => x.Name.LocalName == "p"))
        {
            string line = string.Concat(p.Descendants().Where(x => x.Name.LocalName == "t").Select(t => t.Value));
            if (!string.IsNullOrWhiteSpace(line))
                sb.AppendLine(line);
        }
        return sb.ToString();
    }

    private static string ExtractXlsxText(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Read);
        var sharedStrings = new List<string>();
        var ssEntry = zip.GetEntry("xl/sharedStrings.xml");
        if (ssEntry != null)
        {
            using var s = ssEntry.Open();
            var doc = XDocument.Load(s);
            foreach (var si in doc.Descendants().Where(x => x.Name.LocalName == "si"))
            {
                sharedStrings.Add(string.Concat(si.Descendants().Where(x => x.Name.LocalName == "t").Select(t => t.Value)));
            }
        }

        var sb = new StringBuilder();
        var sheetEntries = zip.Entries
            .Where(e => e.FullName.StartsWith("xl/worksheets/sheet", StringComparison.OrdinalIgnoreCase) && e.FullName.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
            .OrderBy(e => e.FullName, StringComparer.OrdinalIgnoreCase);

        foreach (var sheet in sheetEntries)
        {
            sb.AppendLine($"=== {sheet.Name} ===");
            using var s = sheet.Open();
            var doc = XDocument.Load(s);
            foreach (var row in doc.Descendants().Where(x => x.Name.LocalName == "row"))
            {
                var cells = new List<string>();
                foreach (var c in row.Elements().Where(x => x.Name.LocalName == "c"))
                {
                    string? cellType = c.Attribute("t")?.Value;
                    string? v = c.Elements().FirstOrDefault(x => x.Name.LocalName == "v")?.Value;
                    if (cellType == "s" && int.TryParse(v, out int idx) && idx >= 0 && idx < sharedStrings.Count)
                        cells.Add(sharedStrings[idx]);
                    else if (cellType == "inlineStr")
                        cells.Add(string.Concat(c.Descendants().Where(x => x.Name.LocalName == "t").Select(t => t.Value)));
                    else if (!string.IsNullOrEmpty(v))
                        cells.Add(v);
                }
                if (cells.Count > 0)
                    sb.AppendLine(string.Join(" | ", cells));
            }
        }
        return sb.ToString();
    }

    private static byte[] BuildPdfBytes(string title, List<List<string>> pages)
    {
        var objects = new List<string>();
        // Obj 1: Catalog, Obj 2: Pages, Obj 3: Helvetica Font, then per page (Page obj + Content stream obj)
        int pageCount = pages.Count;
        var pageObjectIds = new List<int>();
        for (int i = 0; i < pageCount; i++)
        {
            pageObjectIds.Add(4 + i * 2);
        }

        objects.Add("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        string kids = string.Join(" ", pageObjectIds.Select(id => $"{id} 0 R"));
        objects.Add($"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {pageCount} >>\nendobj\n");
        objects.Add("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

        for (int i = 0; i < pageCount; i++)
        {
            int pageObjId = 4 + i * 2;
            int contentObjId = pageObjId + 1;
            var contentSb = new StringBuilder();
            contentSb.Append("BT\n/F1 13 Tf\n50 755 Td\n(");
            contentSb.Append(EscapePdfString(i == 0 ? title : $"{title} (cont. p.{i + 1})"));
            contentSb.Append(") Tj\n/F1 10 Tf\n0 -22 Td\n14 TL\n");
            foreach (string line in pages[i])
            {
                contentSb.Append('(').Append(EscapePdfString(line)).Append(") Tj T*\n");
            }
            contentSb.Append("ET\n");
            string streamBody = contentSb.ToString();
            byte[] streamBytes = Encoding.Latin1.GetBytes(streamBody);

            objects.Add($"{pageObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {contentObjId} 0 R >>\nendobj\n");
            objects.Add($"{contentObjId} 0 obj\n<< /Length {streamBytes.Length} >>\nstream\n{streamBody}endstream\nendobj\n");
        }

        using var ms = new MemoryStream();
        void WriteAscii(string s)
        {
            byte[] b = Encoding.Latin1.GetBytes(s);
            ms.Write(b, 0, b.Length);
        }

        WriteAscii("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
        var offsets = new List<long>();
        foreach (string obj in objects)
        {
            offsets.Add(ms.Position);
            WriteAscii(obj);
        }

        long xrefPos = ms.Position;
        WriteAscii($"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        foreach (long off in offsets)
        {
            WriteAscii($"{off:D10} 00000 n \n");
        }
        WriteAscii($"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xrefPos}\n%%EOF\n");
        return ms.ToArray();
    }

    private static string EscapePdfString(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            if (c == '\\') sb.Append("\\\\");
            else if (c == '(') sb.Append("\\(");
            else if (c == ')') sb.Append("\\)");
            else if (c >= 32 && c <= 126) sb.Append(c);
            else if (c == '\t') sb.Append("  ");
            else sb.Append('?');
        }
        return sb.ToString();
    }

    private static List<string> WrapText(string body, int maxChars)
    {
        var result = new List<string>();
        foreach (string rawLine in body.Replace("\r\n", "\n").Split('\n'))
        {
            if (rawLine.Length <= maxChars)
            {
                result.Add(rawLine);
                continue;
            }
            int idx = 0;
            while (idx < rawLine.Length)
            {
                int take = Math.Min(maxChars, rawLine.Length - idx);
                result.Add(rawLine.Substring(idx, take));
                idx += take;
            }
        }
        return result;
    }

    private static int CountOccurrences(string haystack, string needle)
    {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.IndexOf(needle, idx, StringComparison.Ordinal)) >= 0)
        {
            count++;
            idx += needle.Length;
        }
        return count;
    }

    private static string ExtractReadablePdfText(string pdfAscii, int maxChars)
    {
        var sb = new StringBuilder();
        bool inParen = false;
        bool escaped = false;
        for (int i = 0; i < pdfAscii.Length && sb.Length < maxChars; i++)
        {
            char c = pdfAscii[i];
            if (!inParen)
            {
                if (c == '(') inParen = true;
                continue;
            }
            if (escaped)
            {
                sb.Append(c);
                escaped = false;
                continue;
            }
            if (c == '\\')
            {
                escaped = true;
                continue;
            }
            if (c == ')')
            {
                inParen = false;
                sb.Append(' ');
                continue;
            }
            if (c >= 32 && c <= 126)
                sb.Append(c);
        }
        return sb.ToString().Trim();
    }
}
