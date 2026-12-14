using System;
using System.Buffers.Binary;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Windows.Forms;
using FreeRemote.Windows.Input;

namespace FreeRemote.Windows.DeskPilot;

/// <summary>
/// Tier 3: Adaptive visual fallback executor.
/// Produces cropped, bandwidth-adapted JPEG snapshots only when requested after Tier 1/2
/// lack sufficient semantic information, and performs gated coordinate interaction.
/// </summary>
public sealed class Tier3VisualExecutor
{
    private readonly InputInjectionService _inputService;
    private ulong _inputSequence = 1_000_000;

    public Tier3VisualExecutor(InputInjectionService inputService)
    {
        _inputService = inputService;
    }

    public bool CanHandle(string operation) => operation switch
    {
        "visual.capture_region" or "visual.click" or "visual.type_text" => true,
        _ => false
    };

    public TierExecutionResult Execute(string operation, JsonElement args)
    {
        return operation switch
        {
            "visual.capture_region" => CaptureRegion(args),
            "visual.click" => ClickCoordinate(args),
            "visual.type_text" => TypeText(args),
            _ => Fail(operation, "UNSUPPORTED_OPERATION", operation)
        };
    }

    private TierExecutionResult CaptureRegion(JsonElement args)
    {
        try
        {
            Rectangle bounds = Screen.PrimaryScreen?.Bounds ?? new Rectangle(0, 0, 1280, 720);
            int x = GetInt(args, "x", bounds.X);
            int y = GetInt(args, "y", bounds.Y);
            int w = Math.Clamp(GetInt(args, "width", bounds.Width), 32, Math.Max(32, bounds.Width));
            int h = Math.Clamp(GetInt(args, "height", bounds.Height), 32, Math.Max(32, bounds.Height));
            int maxWidth = Math.Clamp(GetInt(args, "maxWidth", 480), 120, 1280);
            long quality = Math.Clamp(GetInt(args, "quality", 55), 25, 85);

            using var rawBmp = new Bitmap(w, h, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(rawBmp))
            {
                g.CopyFromScreen(x, y, 0, 0, new Size(w, h), CopyPixelOperation.SourceCopy);
            }

            int outW = Math.Min(w, maxWidth);
            int outH = Math.Max(1, (int)Math.Round(h * (outW / (double)w)));
            using var resized = new Bitmap(outW, outH, PixelFormat.Format24bppRgb);
            using (var g2 = Graphics.FromImage(resized))
            {
                g2.InterpolationMode = InterpolationMode.HighQualityBilinear;
                g2.DrawImage(rawBmp, 0, 0, outW, outH);
            }

            var codec = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
            using var encParams = new EncoderParameters(1);
            encParams.Param[0] = new EncoderParameter(Encoder.Quality, quality);

            using var ms = new MemoryStream();
            resized.Save(ms, codec, encParams);
            byte[] jpegBytes = ms.ToArray();

            var payload = new
            {
                format = "jpeg",
                width = outW,
                height = outH,
                cropRect = new { x, y, width = w, height = h },
                quality,
                byteCount = jpegBytes.Length,
                imageBase64 = Convert.ToBase64String(jpegBytes)
            };
            return new TierExecutionResult(true, "visual.capture_region", "TIER3_VISUAL", JsonSerializer.SerializeToElement(payload));
        }
        catch (Exception ex)
        {
            return Fail("visual.capture_region", "VISUAL_CAPTURE_ERROR", ex.Message);
        }
    }

    private TierExecutionResult ClickCoordinate(JsonElement args)
    {
        if (!_inputService.IsRemoteControlAllowed)
            return Fail("visual.click", "PERMISSION_DENIED", "Visual click blocked; owner permission required.");

        int normX = Math.Clamp(GetInt(args, "normX", 32767), 0, 65535);
        int normY = Math.Clamp(GetInt(args, "normY", 32767), 0, 65535);

        byte[] move = BuildMouseMoveAbsPacket(_inputSequence++, (ushort)normX, (ushort)normY);
        byte[] click = BuildMouseButtonPacket(_inputSequence++, InputProtocol.MouseButtonId.Left, InputProtocol.ButtonState.Click);

        bool mOk = _inputService.ProcessAndInject(move);
        bool cOk = _inputService.ProcessAndInject(click);
        if (!mOk || !cOk)
            return Fail("visual.click", "INPUT_INJECTION_FAILED", "Remote input rejected.");

        return new TierExecutionResult(true, "visual.click", "TIER3_VISUAL",
            JsonSerializer.SerializeToElement(new { clicked = true, normX, normY }));
    }

    private TierExecutionResult TypeText(JsonElement args)
    {
        if (!_inputService.IsRemoteControlAllowed)
            return Fail("visual.type_text", "PERMISSION_DENIED", "Visual typing blocked; owner permission required.");

        string text = args.TryGetProperty("text", out var tEl) && tEl.ValueKind == JsonValueKind.String
            ? tEl.GetString() ?? string.Empty
            : string.Empty;

        int injected = 0;
        foreach (char ch in text.Take(256))
        {
            byte[] pkt = BuildKeyboardCharPacket(_inputSequence++, ch);
            if (_inputService.ProcessAndInject(pkt))
                injected++;
        }

        return new TierExecutionResult(true, "visual.type_text", "TIER3_VISUAL",
            JsonSerializer.SerializeToElement(new { typedChars = injected }));
    }

    private static byte[] BuildMouseMoveAbsPacket(ulong seq, ushort normX, ushort normY)
    {
        byte[] pkt = new byte[InputProtocol.HeaderSize + 4];
        WriteFrinHeader(pkt, seq, InputProtocol.EventType.MouseMoveAbsolute, 4);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(InputProtocol.HeaderSize, 2), normX);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(InputProtocol.HeaderSize + 2, 2), normY);
        return pkt;
    }

    private static byte[] BuildMouseButtonPacket(ulong seq, InputProtocol.MouseButtonId button, InputProtocol.ButtonState state)
    {
        byte[] pkt = new byte[InputProtocol.HeaderSize + 2];
        WriteFrinHeader(pkt, seq, InputProtocol.EventType.MouseButton, 2);
        pkt[InputProtocol.HeaderSize] = (byte)button;
        pkt[InputProtocol.HeaderSize + 1] = (byte)state;
        return pkt;
    }

    private static byte[] BuildKeyboardCharPacket(ulong seq, char ch)
    {
        byte[] pkt = new byte[InputProtocol.HeaderSize + 2];
        WriteFrinHeader(pkt, seq, InputProtocol.EventType.KeyboardChar, 2);
        BinaryPrimitives.WriteUInt16LittleEndian(pkt.AsSpan(InputProtocol.HeaderSize, 2), ch);
        return pkt;
    }

    private static void WriteFrinHeader(byte[] pkt, ulong seq, InputProtocol.EventType type, uint payloadLen)
    {
        InputProtocol.Magic.CopyTo(pkt, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(pkt.AsSpan(4, 8), seq);
        BinaryPrimitives.WriteUInt64LittleEndian(pkt.AsSpan(12, 8), (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        pkt[20] = (byte)type;
        BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(21, 4), payloadLen);
    }

    private static int GetInt(JsonElement obj, string key, int fallback) =>
        obj.TryGetProperty(key, out var el) && el.TryGetInt32(out int v) ? v : fallback;

    private static TierExecutionResult Fail(string op, string code, string msg) =>
        new(false, op, "TIER3_VISUAL", JsonSerializer.SerializeToElement(new { errorCode = code, message = msg }), code, msg);
}
