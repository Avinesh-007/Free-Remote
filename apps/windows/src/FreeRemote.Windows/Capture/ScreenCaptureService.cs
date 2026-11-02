using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;

namespace FreeRemote.Windows.Capture;

public class ScreenCaptureService : IDisposable
{
    private static readonly byte[] MagicHeader = "FRFR"u8.ToArray();
    public const int HeaderSize = 29;
    public const int MaxPayloadSize = 2 * 1024 * 1024; // 2 MB strict limit
    public const int TargetWidth = 640;
    public const int TargetHeight = 360;

    private readonly object _syncLock = new();
    private bool _isCapturing;
    private int _targetFps = 8;
    private long _minFrameIntervalTicks;

    private IntPtr _d3dDevice = IntPtr.Zero;
    private IntPtr _d3dContext = IntPtr.Zero;
    private IDirect3DDevice? _winrtDevice;
    private IntPtr _stagingTexture = IntPtr.Zero;

    private Direct3D11CaptureFramePool? _framePool;
    private GraphicsCaptureSession? _session;
    private GraphicsCaptureItem? _captureItem;

    private ImageCodecInfo? _jpegCodec;
    private EncoderParameters? _encoderParams;

    private ulong _frameSequence;
    private long _lastFrameTicks;
    private int _fpsCounter;
    private long _fpsLastResetTicks;
    private long _bytesInCurrentSecond;

    public bool IsCapturing
    {
        get { lock (_syncLock) return _isCapturing; }
    }

    public int TargetFps
    {
        get => _targetFps;
        set
        {
            _targetFps = Math.Clamp(value, 1, 30);
            _minFrameIntervalTicks = Stopwatch.Frequency / _targetFps;
        }
    }

    public double CurrentFps { get; private set; }
    public double AverageFrameSizeKb { get; private set; }
    public double BandwidthKbps { get; private set; }
    public ulong TotalFramesSent => _frameSequence;

    public event Action<byte[]>? OnFrameReady;
    public event Action<string>? OnLog;
    public event Action? OnCaptureStopped;

    public ScreenCaptureService()
    {
        TargetFps = 8; // Default 8 FPS
        InitJpegEncoder(65L);
    }

    private void InitJpegEncoder(long quality)
    {
        foreach (var codec in ImageCodecInfo.GetImageEncoders())
        {
            if (codec.FormatID == ImageFormat.Jpeg.Guid)
            {
                _jpegCodec = codec;
                break;
            }
        }

        if (_jpegCodec == null)
            throw new InvalidOperationException("JPEG Encoder not found in system.");

        _encoderParams = new EncoderParameters(1);
        _encoderParams.Param[0] = new EncoderParameter(Encoder.Quality, quality);
    }

    public void StartCapture(IntPtr hMonitor, int targetFps = 8)
    {
        lock (_syncLock)
        {
            if (_isCapturing) return;

            TargetFps = targetFps;
            _frameSequence = 0;
            _lastFrameTicks = 0;
            _fpsCounter = 0;
            _fpsLastResetTicks = Stopwatch.GetTimestamp();
            _bytesInCurrentSecond = 0;

            OnLog?.Invoke($"[WGC:INIT] Initializing Direct3D 11 device and monitor capture...");

            // 1. D3D11 device
            var (d3d, ctx, winrtDev) = Direct3D11Helper.CreateD3DDevice();
            _d3dDevice = d3d;
            _d3dContext = ctx;
            _winrtDevice = winrtDev;

            // 2. Capture Item
            _captureItem = Direct3D11Helper.CreateCaptureItemForMonitor(hMonitor);
            int monWidth = _captureItem.Size.Width;
            int monHeight = _captureItem.Size.Height;
            OnLog?.Invoke($"[WGC:ITEM] Target Monitor: {monWidth}x{monHeight}");

            // 3. Staging Texture
            _stagingTexture = Direct3D11Helper.CreateStagingTexture(_d3dDevice, monWidth, monHeight);

            // 4. Frame Pool
            _framePool = Direct3D11CaptureFramePool.CreateFreeThreaded(
                _winrtDevice,
                DirectXPixelFormat.B8G8R8A8UIntNormalized,
                2,
                _captureItem.Size);

            _framePool.FrameArrived += OnFrameArrived;

            // 5. Session
            _session = _framePool.CreateCaptureSession(_captureItem);
            if (GraphicsCaptureSession.IsSupported())
            {
                _session.IsCursorCaptureEnabled = true;
            }

            _session.StartCapture();
            _isCapturing = true;
            OnLog?.Invoke($"[WGC:START] Screen capture active at {TargetFps} FPS (640x360 downscaled).");
        }
    }

    private void OnFrameArrived(Direct3D11CaptureFramePool sender, object args)
    {
        lock (_syncLock)
        {
            if (!_isCapturing || _framePool == null || _captureItem == null) return;

            long nowTicks = Stopwatch.GetTimestamp();
            long elapsedTicks = nowTicks - _lastFrameTicks;

            // Rate throttle to TargetFps
            if (_lastFrameTicks != 0 && elapsedTicks < _minFrameIntervalTicks)
            {
                // Discard extra frame from pool to keep buffer fresh
                using var discardFrame = sender.TryGetNextFrame();
                return;
            }

            using var frame = sender.TryGetNextFrame();
            if (frame == null) return;

            _lastFrameTicks = nowTicks;

            try
            {
                byte[]? jpegData = Direct3D11Helper.CopyAndEncodeJpeg(
                    _d3dContext,
                    _stagingTexture,
                    frame.Surface,
                    _captureItem.Size.Width,
                    _captureItem.Size.Height,
                    TargetWidth,
                    TargetHeight,
                    _jpegCodec!,
                    _encoderParams!);

                if (jpegData == null || jpegData.Length == 0) return;

                if (jpegData.Length > MaxPayloadSize)
                {
                    OnLog?.Invoke($"[WGC:WARN] Frame payload exceeded 2MB limit ({jpegData.Length} bytes), dropping.");
                    return;
                }

                _frameSequence++;
                byte[] packet = CreateFramePacket(_frameSequence, (uint)jpegData.Length, jpegData);

                // Update FPS & Bandwidth metrics
                _fpsCounter++;
                _bytesInCurrentSecond += packet.Length;
                long metricsElapsed = nowTicks - _fpsLastResetTicks;
                if (metricsElapsed >= Stopwatch.Frequency)
                {
                    CurrentFps = (double)_fpsCounter * Stopwatch.Frequency / metricsElapsed;
                    BandwidthKbps = (double)_bytesInCurrentSecond * 8 / 1024.0 / ((double)metricsElapsed / Stopwatch.Frequency);
                    AverageFrameSizeKb = (double)packet.Length / 1024.0;
                    _fpsCounter = 0;
                    _bytesInCurrentSecond = 0;
                    _fpsLastResetTicks = nowTicks;
                }

                OnFrameReady?.Invoke(packet);
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[WGC:ERROR] Frame processing error: {ex.Message}");
            }
        }
    }

    private static byte[] CreateFramePacket(ulong sequence, uint payloadLength, byte[] jpegData)
    {
        byte[] packet = new byte[HeaderSize + payloadLength];

        // 0..3: Magic "FRFR"
        MagicHeader.CopyTo(packet.AsSpan(0, 4));

        // 4..11: FrameSeq u64 Big-Endian
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(4, 8), sequence);

        // 12..19: TimestampMs u64 Big-Endian
        ulong nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(12, 8), nowMs);

        // 20..21: Width u16 Big-Endian (640)
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20, 2), (ushort)TargetWidth);

        // 22..23: Height u16 Big-Endian (360)
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), (ushort)TargetHeight);

        // 24: Codec u8 (0x01 = JPEG)
        packet[24] = 0x01;

        // 25..28: PayloadLen u32 Big-Endian
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(25, 4), payloadLength);

        // 29..end: Payload
        jpegData.CopyTo(packet.AsSpan(HeaderSize, (int)payloadLength));

        return packet;
    }

    public void StopCapture()
    {
        lock (_syncLock)
        {
            if (!_isCapturing) return;
            _isCapturing = false;

            OnLog?.Invoke("[WGC:STOP] Stopping screen capture and releasing GPU resources...");

            try
            {
                if (_framePool != null)
                {
                    _framePool.FrameArrived -= OnFrameArrived;
                    _session?.Dispose();
                    _session = null;
                    _framePool.Dispose();
                    _framePool = null;
                }
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[WGC:WARN] Exception during session cleanup: {ex.Message}");
            }

            if (_stagingTexture != IntPtr.Zero)
            {
                Marshal.Release(_stagingTexture);
                _stagingTexture = IntPtr.Zero;
            }

            if (_d3dContext != IntPtr.Zero)
            {
                Marshal.Release(_d3dContext);
                _d3dContext = IntPtr.Zero;
            }

            if (_d3dDevice != IntPtr.Zero)
            {
                Marshal.Release(_d3dDevice);
                _d3dDevice = IntPtr.Zero;
            }

            _winrtDevice?.Dispose();
            _winrtDevice = null;
            _captureItem = null;

            CurrentFps = 0;
            BandwidthKbps = 0;
            OnLog?.Invoke("[WGC:STOPPED] Screen capture fully stopped.");
            OnCaptureStopped?.Invoke();
        }
    }

    public void Dispose()
    {
        StopCapture();
        _encoderParams?.Dispose();
        GC.SuppressFinalize(this);
    }
}
