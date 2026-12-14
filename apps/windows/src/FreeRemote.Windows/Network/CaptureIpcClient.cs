using System;
using System.Buffers.Binary;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using FreeRemote.Windows.Input;

namespace FreeRemote.Windows.Network;

public class CaptureIpcClient : IDisposable
{
    public const string Host = "127.0.0.1";
    public const int DefaultPort = 49152;
    private const int Port = DefaultPort;
    private const int ReconnectIntervalMs = 1500; // Continuous 1.5-second reconnect loop

    private readonly string _tokenPath;
    private readonly int _port;
    private readonly object _lock = new();
    private TcpClient? _tcpClient;
    private NetworkStream? _networkStream;
    private bool _isConnected;
    private CancellationTokenSource? _cts;
    private Task? _reconnectLoopTask;
    private int _consecutiveFailures;

    public bool IsConnected
    {
        get { lock (_lock) return _isConnected; }
    }

    public event Action<string>? OnLog;
    public event Action? OnConnected;
    public event Action? OnDisconnected;
    public event Action<byte[]>? OnInputPacketReceived;

    public CaptureIpcClient(string? customTokenPath = null, int port = DefaultPort)
    {
        _tokenPath = customTokenPath ?? GetDefaultTokenPath();
        _port = port;
    }

    public static string GetDefaultTokenPath() => LoopbackIpcAuth.GetTokenPath("ipc_capture_input.token");

    /// <summary>
    /// Starts the continuous background auto-reconnect loop on app startup.
    /// Probes 127.0.0.1:49152 every 1.5 seconds when not connected.
    /// </summary>
    public void StartAutoConnect()
    {
        lock (_lock)
        {
            if (_cts != null && !_cts.IsCancellationRequested) return;

            _cts = new CancellationTokenSource();
            _reconnectLoopTask = Task.Run(() => ReconnectLoopAsync(_cts.Token));
        }
    }

    private async Task ReconnectLoopAsync(CancellationToken token)
    {
        OnLog?.Invoke($"[IPC:INIT] Continuous auto-reconnect active for {Host}:{_port} (1.5s interval)...");

        while (!token.IsCancellationRequested)
        {
            if (!IsConnected)
            {
                try
                {
                    if (!File.Exists(_tokenPath))
                    {
                        _consecutiveFailures++;
                        if (_consecutiveFailures == 1 || _consecutiveFailures % 10 == 0)
                        {
                            OnLog?.Invoke($"[IPC:WAIT] Token file not found at '{_tokenPath}'. Rust Host may still be starting...");
                        }
                        await Task.Delay(ReconnectIntervalMs, token);
                        continue;
                    }

                    var client = new TcpClient();
                    // Disable Nagle's algorithm for immediate frame packet transmission
                    client.NoDelay = true;

                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    connectCts.CancelAfter(1400);

                    await client.ConnectAsync(Host, _port, connectCts.Token);

                    NetworkStream stream = client.GetStream();

                    try
                    {
                        await LoopbackIpcAuth.AuthenticateAsync(stream, _tokenPath, token);
                    }
                    catch
                    {
                        client.Close();
                        throw;
                    }

                    lock (_lock)
                    {
                        _tcpClient = client;
                        _networkStream = stream;
                        _isConnected = true;
                        _consecutiveFailures = 0;
                    }

                    OnLog?.Invoke($"[IPC:CONNECTED] Authenticated and linked to local FreeRemote Rust Host on port {_port}.");
                    OnConnected?.Invoke();

                    // Start background input packet receiver loop
                    _ = Task.Run(() => ReadLoopAsync(stream, token));
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _consecutiveFailures++;
                    // Log connection failures instead of silently swallowing them
                    if (_consecutiveFailures == 1)
                    {
                        OnLog?.Invoke($"[IPC:WAIT] Rust Host auth/connect pending at {Host}:{_port} ({ex.Message}). Retrying every 1.5s...");
                    }
                    else if (_consecutiveFailures % 10 == 0)
                    {
                        // Periodically re-log status every ~15s so user knows it's actively trying
                        OnLog?.Invoke($"[IPC:RETRY] Probing {Host}:{_port}... ({_consecutiveFailures} attempts: {ex.Message})");
                    }
                }
            }
            else
            {
                // Socket health check: verify socket is still open and responsive
                bool isAlive = false;
                lock (_lock)
                {
                    if (_tcpClient?.Client != null)
                    {
                        try
                        {
                            isAlive = !(_tcpClient.Client.Poll(1000, SelectMode.SelectRead) && _tcpClient.Client.Available == 0);
                        }
                        catch
                        {
                            isAlive = false;
                        }
                    }
                }

                if (!isAlive)
                {
                    OnLog?.Invoke("[IPC:WARN] Local Rust Host closed socket or disconnected. Reconnecting...");
                    DisconnectInternal();
                }
            }

            try
            {
                await Task.Delay(ReconnectIntervalMs, token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Sends a frame packet (29-byte header + JPEG payload) across the local IPC link.
    /// </summary>
    public bool SendFrame(byte[] packet)
    {
        lock (_lock)
        {
            if (!_isConnected || _networkStream == null) return false;

            try
            {
                _networkStream.Write(packet, 0, packet.Length);
                return true;
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[IPC:SEND_ERROR] Frame transmission error: {ex.Message}. Dropping frame and reconnecting...");
                DisconnectInternal();
                return false;
            }
        }
    }

    private void DisconnectInternal()
    {
        lock (_lock)
        {
            if (!_isConnected) return;
            _isConnected = false;

            try { _networkStream?.Close(); } catch { }
            try { _tcpClient?.Close(); } catch { }

            _networkStream = null;
            _tcpClient = null;
        }

        OnLog?.Invoke("[IPC:DISCONNECTED] Disconnected from FreeRemote Rust Host.");
        OnDisconnected?.Invoke();
    }

    /// <summary>
    /// Background loop reading 25-byte FRIN input packets from the Rust host.
    /// </summary>
    private async Task ReadLoopAsync(NetworkStream stream, CancellationToken token)
    {
        byte[] headerBuffer = new byte[InputProtocol.HeaderSize];

        try
        {
            while (!token.IsCancellationRequested)
            {
                // 1. Read exactly 25-byte FRIN header
                int headerRead = 0;
                while (headerRead < InputProtocol.HeaderSize)
                {
                    int read = await stream.ReadAsync(headerBuffer.AsMemory(headerRead, InputProtocol.HeaderSize - headerRead), token);
                    if (read == 0)
                    {
                        // Socket closed by host
                        DisconnectInternal();
                        return;
                    }
                    headerRead += read;
                }

                // 2. Validate Magic "FRIN"
                if (headerBuffer[0] != 'F' || headerBuffer[1] != 'R' ||
                    headerBuffer[2] != 'I' || headerBuffer[3] != 'N')
                {
                    OnLog?.Invoke("[IPC:WARN] Discarding invalid packet magic on input stream.");
                    continue;
                }

                // 3. Read Little-Endian Payload Length
                uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(headerBuffer.AsSpan(21..25));
                if (payloadLen > 64)
                {
                    OnLog?.Invoke($"[IPC:WARN] Excessive input payload length: {payloadLen} bytes. Dropping.");
                    continue;
                }

                // 4. Read Payload
                byte[] fullPacket = new byte[InputProtocol.HeaderSize + payloadLen];
                Buffer.BlockCopy(headerBuffer, 0, fullPacket, 0, InputProtocol.HeaderSize);

                int payloadRead = 0;
                while (payloadRead < payloadLen)
                {
                    int read = await stream.ReadAsync(fullPacket.AsMemory(InputProtocol.HeaderSize + payloadRead, (int)payloadLen - payloadRead), token);
                    if (read == 0)
                    {
                        DisconnectInternal();
                        return;
                    }
                    payloadRead += read;
                }

                // 5. Dispatch input packet for validation and injection
                OnInputPacketReceived?.Invoke(fullPacket);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (IsConnected)
            {
                OnLog?.Invoke($"[IPC:READ_ERROR] Input read stream error: {ex.Message}");
                DisconnectInternal();
            }
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            _cts?.Cancel();
            _cts?.Dispose();
            _cts = null;
        }
        DisconnectInternal();
    }

    public void Dispose()
    {
        Stop();
        GC.SuppressFinalize(this);
    }
}
