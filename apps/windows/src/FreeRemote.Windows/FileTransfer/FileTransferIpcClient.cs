using System;
using System.Buffers.Binary;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace FreeRemote.Windows.FileTransfer;

/// <summary>
/// Authenticated local TCP IPC client for FreeRemote File Transfer.
/// Connects to 127.0.0.1:49154, authenticates with the Rust Host using the 32-byte secret token
/// via FRAU handshake, and exchanges FRFT wire protocol packets.
/// </summary>
public class FileTransferIpcClient : IDisposable
{
    public const string Host = "127.0.0.1";
    public const int DefaultPort = 49154;
    public const int Port = DefaultPort;
    public const int TokenLength = 32;
    public const int AuthPacketLength = 36; // 4 bytes "FRAU" + 32 bytes token
    public const int ReconnectIntervalMs = 1500;

    public static readonly byte[] AuthMagic = Encoding.ASCII.GetBytes("FRAU");
    public static readonly byte[] AuthAck = Encoding.ASCII.GetBytes("FRAK");

    private readonly string _customTokenPath;
    private readonly int _port;
    private readonly object _stateLock = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);

    private TcpClient? _tcpClient;
    private NetworkStream? _networkStream;
    private bool _isConnected;
    private CancellationTokenSource? _cts;
    private Task? _reconnectLoopTask;
    private int _consecutiveFailures;

    public bool IsConnected
    {
        get { lock (_stateLock) return _isConnected; }
    }

    public event Action<string>? OnLog;
    public event Action? OnConnected;
    public event Action? OnDisconnected;
    public event Action<byte[]>? OnPacketReceived;

    public FileTransferIpcClient(string? customTokenPath = null, int port = DefaultPort)
    {
        _customTokenPath = customTokenPath ?? GetDefaultTokenPath();
        _port = port;
    }

    /// <summary>
    /// Resolves canonical path to %LOCALAPPDATA%\FreeRemote\ipc_file_transfer.token.
    /// </summary>
    public static string GetDefaultTokenPath()
    {
        string? localAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            string? userProfile = Environment.GetEnvironmentVariable("USERPROFILE");
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                localAppData = Path.Combine(userProfile, "AppData", "Local");
            }
            else
            {
                localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            }
        }
        return Path.Combine(localAppData, "FreeRemote", "ipc_file_transfer.token");
    }

    /// <summary>
    /// Starts background continuous auto-reconnection loop.
    /// </summary>
    public void StartAutoConnect()
    {
        lock (_stateLock)
        {
            if (_cts != null && !_cts.IsCancellationRequested) return;

            _cts = new CancellationTokenSource();
            _reconnectLoopTask = Task.Run(() => ReconnectLoopAsync(_cts.Token));
        }
    }

    private async Task ReconnectLoopAsync(CancellationToken token)
    {
        OnLog?.Invoke($"[IPC_FILE:INIT] Continuous auto-reconnect active for {Host}:{_port} (1.5s interval)...");

        while (!token.IsCancellationRequested)
        {
            if (!IsConnected)
            {
                try
                {
                    // 1. Read 32-byte secret token
                    if (!File.Exists(_customTokenPath))
                    {
                        _consecutiveFailures++;
                        if (_consecutiveFailures == 1 || _consecutiveFailures % 10 == 0)
                        {
                            OnLog?.Invoke($"[IPC_FILE:WAIT] Token file not found at '{_customTokenPath}'. Rust Host may still be starting...");
                        }
                        await Task.Delay(ReconnectIntervalMs, token);
                        continue;
                    }

                    byte[] secretToken = await File.ReadAllBytesAsync(_customTokenPath, token);
                    if (secretToken.Length != TokenLength)
                    {
                        _consecutiveFailures++;
                        if (_consecutiveFailures % 10 == 1)
                        {
                            OnLog?.Invoke($"[IPC_FILE:ERROR] Token file has invalid size ({secretToken.Length} bytes, expected {TokenLength}).");
                        }
                        await Task.Delay(ReconnectIntervalMs, token);
                        continue;
                    }

                    // 2. Connect to TCP port
                    var client = new TcpClient { NoDelay = true };
                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    connectCts.CancelAfter(1400);

                    await client.ConnectAsync(Host, _port, connectCts.Token);
                    NetworkStream stream = client.GetStream();

                    // 3. Authenticate with FRAU handshake within 2 seconds
                    using var authCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    authCts.CancelAfter(TimeSpan.FromSeconds(2));

                    byte[] authPayload = new byte[AuthPacketLength];
                    Buffer.BlockCopy(AuthMagic, 0, authPayload, 0, 4);
                    Buffer.BlockCopy(secretToken, 0, authPayload, 4, TokenLength);

                    await stream.WriteAsync(authPayload.AsMemory(0, AuthPacketLength), authCts.Token);
                    await stream.FlushAsync(authCts.Token);

                    // 4. Await 4-byte FRAK acknowledgment
                    byte[] ackBuffer = new byte[4];
                    int ackRead = 0;
                    while (ackRead < 4)
                    {
                        int read = await stream.ReadAsync(ackBuffer.AsMemory(ackRead, 4 - ackRead), authCts.Token);
                        if (read == 0)
                            throw new IOException("Host closed connection during authentication.");
                        ackRead += read;
                    }

                    if (ackBuffer[0] != AuthAck[0] || ackBuffer[1] != AuthAck[1] ||
                        ackBuffer[2] != AuthAck[2] || ackBuffer[3] != AuthAck[3])
                    {
                        throw new InvalidDataException("Invalid authentication response received from Host.");
                    }

                    lock (_stateLock)
                    {
                        _tcpClient = client;
                        _networkStream = stream;
                        _isConnected = true;
                        _consecutiveFailures = 0;
                    }

                    OnLog?.Invoke($"[IPC_FILE:CONNECTED] Authenticated and connected to FreeRemote Rust Host on port {_port}.");
                    OnConnected?.Invoke();

                    // 5. Start background FRFT packet reader loop
                    _ = Task.Run(() => ReadLoopAsync(stream, token));
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _consecutiveFailures++;
                    if (_consecutiveFailures == 1)
                    {
                        OnLog?.Invoke($"[IPC_FILE:WAIT] Host not listening at {Host}:{_port} ({ex.Message}). Retrying every 1.5s...");
                    }
                    else if (_consecutiveFailures % 10 == 0)
                    {
                        OnLog?.Invoke($"[IPC_FILE:RETRY] Probing {Host}:{_port}... ({_consecutiveFailures} attempts: {ex.Message})");
                    }
                }
            }
            else
            {
                // Socket health check: verify socket is still open
                bool isAlive = false;
                lock (_stateLock)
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
                    OnLog?.Invoke("[IPC_FILE:WARN] Host closed socket or disconnected. Reconnecting...");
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
    /// Background loop reading 27-byte FRFT headers and payloads from the Rust host.
    /// </summary>
    private async Task ReadLoopAsync(NetworkStream stream, CancellationToken token)
    {
        byte[] headerBuffer = new byte[FileTransferProtocol.HeaderSize];

        try
        {
            while (!token.IsCancellationRequested)
            {
                // 1. Read exactly 27-byte FRFT header
                int headerRead = 0;
                while (headerRead < FileTransferProtocol.HeaderSize)
                {
                    int read = await stream.ReadAsync(headerBuffer.AsMemory(headerRead, FileTransferProtocol.HeaderSize - headerRead), token);
                    if (read == 0)
                    {
                        DisconnectInternal();
                        return;
                    }
                    headerRead += read;
                }

                // 2. Validate Magic "FRFT"
                if (headerBuffer[0] != FileTransferProtocol.Magic[0] ||
                    headerBuffer[1] != FileTransferProtocol.Magic[1] ||
                    headerBuffer[2] != FileTransferProtocol.Magic[2] ||
                    headerBuffer[3] != FileTransferProtocol.Magic[3])
                {
                    OnLog?.Invoke("[IPC_FILE:WARN] Discarding packet with invalid magic on file transfer stream.");
                    DisconnectInternal();
                    return;
                }

                // 3. Read Little-Endian Payload Length
                uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(headerBuffer.AsSpan(13..17));
                if (payloadLen > FileTransferProtocol.MaxDataPayloadSize)
                {
                    OnLog?.Invoke($"[IPC_FILE:ERROR] Oversized FRFT payload: {payloadLen} bytes. Closing connection.");
                    DisconnectInternal();
                    return;
                }

                // 4. Read Payload
                byte[] fullPacket = new byte[FileTransferProtocol.HeaderSize + payloadLen];
                Buffer.BlockCopy(headerBuffer, 0, fullPacket, 0, FileTransferProtocol.HeaderSize);

                int payloadRead = 0;
                while (payloadRead < payloadLen)
                {
                    int read = await stream.ReadAsync(fullPacket.AsMemory(FileTransferProtocol.HeaderSize + payloadRead, (int)payloadLen - payloadRead), token);
                    if (read == 0)
                    {
                        DisconnectInternal();
                        return;
                    }
                    payloadRead += read;
                }

                // 5. Dispatch complete packet for processing
                OnPacketReceived?.Invoke(fullPacket);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (IsConnected)
            {
                OnLog?.Invoke($"[IPC_FILE:READ_ERROR] Read stream error: {ex.Message}");
                DisconnectInternal();
            }
        }
    }

    /// <summary>
    /// Thread-safe packet transmission across the authenticated IPC link.
    /// </summary>
    public async Task<bool> SendPacketAsync(byte[] packet, CancellationToken cancellationToken = default)
    {
        if (packet == null || packet.Length < FileTransferProtocol.HeaderSize)
            return false;

        NetworkStream? stream;
        lock (_stateLock)
        {
            if (!_isConnected || _networkStream == null)
                return false;
            stream = _networkStream;
        }

        await _sendLock.WaitAsync(cancellationToken);
        try
        {
            await stream.WriteAsync(packet.AsMemory(), cancellationToken);
            await stream.FlushAsync(cancellationToken);
            return true;
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"[IPC_FILE:SEND_ERROR] Error transmitting packet: {ex.Message}");
            DisconnectInternal();
            return false;
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private void DisconnectInternal()
    {
        lock (_stateLock)
        {
            if (!_isConnected) return;
            _isConnected = false;

            try { _networkStream?.Close(); } catch { }
            try { _tcpClient?.Close(); } catch { }

            _networkStream = null;
            _tcpClient = null;
        }

        OnLog?.Invoke("[IPC_FILE:DISCONNECTED] Disconnected from FreeRemote Rust Host file transfer IPC.");
        OnDisconnected?.Invoke();
    }

    public void Stop()
    {
        lock (_stateLock)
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
        _sendLock.Dispose();
        GC.SuppressFinalize(this);
    }
}
