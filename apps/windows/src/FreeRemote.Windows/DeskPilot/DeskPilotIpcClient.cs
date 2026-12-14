using System;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using FreeRemote.Windows.Network;

namespace FreeRemote.Windows.DeskPilot;

/// <summary>
/// Authenticated loopback TCP client for Stream 6 (127.0.0.1:49155) using FRAU/FRAK
/// and strict DPCR framing.
/// </summary>
public sealed class DeskPilotIpcClient : IDisposable
{
    private readonly int _port;
    private readonly string _tokenPath;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);

    private TcpClient? _client;
    private NetworkStream? _stream;
    private bool _isConnected;

    public bool IsConnected => _isConnected;

    public event Action? OnConnected;
    public event Action? OnDisconnected;
    public event Action<DeskPilotProtocol.DpcrHeader, string>? OnPacketReceived;
    public event Action<string>? OnLog;

    public DeskPilotIpcClient(int port = DeskPilotProtocol.DefaultIpcPort, string? tokenPath = null)
    {
        _port = port;
        _tokenPath = tokenPath ?? LoopbackIpcAuth.GetTokenPath(DeskPilotProtocol.TokenFileName);
    }

    public void StartAutoConnect()
    {
        _ = Task.Run(() => ConnectionLoopAsync(_cts.Token));
    }

    private async Task ConnectionLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                OnLog?.Invoke($"[IPC:DESKPILOT] Connecting to authenticated DeskPilot bridge at 127.0.0.1:{_port}...");
                _client = new TcpClient { NoDelay = true };
                await _client.ConnectAsync("127.0.0.1", _port, ct);
                _stream = _client.GetStream();

                await LoopbackIpcAuth.AuthenticateAsync(_stream, _tokenPath, ct);

                _isConnected = true;
                OnConnected?.Invoke();
                OnLog?.Invoke("[IPC:DESKPILOT] Authenticated and ready for Stream 6 commands.");

                await ReadLoopAsync(_stream, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested)
                    OnLog?.Invoke($"[IPC:DESKPILOT:WARN] Disconnected: {ex.Message}");
            }
            finally
            {
                if (_isConnected)
                {
                    _isConnected = false;
                    OnDisconnected?.Invoke();
                }
                CleanupSocket();
            }

            try
            {
                await Task.Delay(2000, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task ReadLoopAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] hdrBuf = new byte[DeskPilotProtocol.HeaderSize];
        while (!ct.IsCancellationRequested)
        {
            if (!await ReadExactAsync(stream, hdrBuf, ct))
                break;

            if (!DeskPilotProtocol.TryParseHeader(hdrBuf, out var hdr))
            {
                OnLog?.Invoke("[IPC:DESKPILOT:ERROR] Received malformed DPCR header from Rust bridge; resetting connection.");
                break;
            }

            byte[] packet = new byte[DeskPilotProtocol.HeaderSize + hdr.PayloadLength];
            Buffer.BlockCopy(hdrBuf, 0, packet, 0, DeskPilotProtocol.HeaderSize);
            if (hdr.PayloadLength > 0)
            {
                if (!await ReadExactAsync(stream, packet.AsMemory(DeskPilotProtocol.HeaderSize), ct))
                    break;
            }

            if (!DeskPilotProtocol.TryParsePacket(packet, out var parsedHdr, out string jsonPayload))
            {
                OnLog?.Invoke("[IPC:DESKPILOT:WARN] Rejected invalid DPCR UTF-8/JSON packet.");
                continue;
            }

            OnPacketReceived?.Invoke(parsedHdr, jsonPayload);
        }
    }

    public async Task<bool> SendPacketAsync(byte[] packet, CancellationToken ct = default)
    {
        var stream = _stream;
        if (!_isConnected || stream == null)
            return false;

        await _sendLock.WaitAsync(ct);
        try
        {
            if (!_isConnected || _stream == null)
                return false;
            await _stream.WriteAsync(packet, ct);
            await _stream.FlushAsync(ct);
            return true;
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[IPC:DESKPILOT:WARN] Send failed: {ex.Message}");
            return false;
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private static async Task<bool> ReadExactAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.Slice(offset), ct);
            if (read == 0)
                return false;
            offset += read;
        }
        return true;
    }

    private void CleanupSocket()
    {
        try { _stream?.Dispose(); } catch { }
        try { _client?.Dispose(); } catch { }
        _stream = null;
        _client = null;
    }

    public void Dispose()
    {
        _cts.Cancel();
        CleanupSocket();
        _sendLock.Dispose();
        _cts.Dispose();
    }
}
