using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using FreeRemote.Windows.Capture;
using FreeRemote.Windows.Input;
using FreeRemote.Windows.Network;
using FreeRemote.Windows.Views;
using WFormScreen = System.Windows.Forms.Screen;

namespace FreeRemote.Windows;

public partial class MainWindow : Window
{
    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromPoint(POINT pt, uint dwFlags);

    private class MonitorItem
    {
        public IntPtr HMonitor { get; set; }
        public string DisplayName { get; set; } = string.Empty;
        public override string ToString() => DisplayName;
    }

    private readonly ScreenCaptureService _captureService;
    private readonly CaptureIpcClient _ipcClient;
    private readonly InputInjectionService _inputService;
    private SharingIndicatorWindow? _indicatorWindow;
    private readonly DispatcherTimer _telemetryTimer;

    public MainWindow()
    {
        InitializeComponent();

        _captureService = new ScreenCaptureService();
        _ipcClient = new CaptureIpcClient();
        _inputService = new InputInjectionService();

        _captureService.OnLog += Log;
        _captureService.OnFrameReady += OnFrameReady;
        _captureService.OnCaptureStopped += OnCaptureStopped;

        _inputService.OnLog += Log;
        _inputService.OnRemoteControlAllowedChanged += OnRemoteControlAllowedChanged;

        _ipcClient.OnLog += Log;
        _ipcClient.OnConnected += () => Dispatcher.Invoke(() =>
        {
            IpcStatusBadge.Text = "Rust Host IPC: Connected";
            IpcStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x81, 0xC7, 0x84)); // Green
            IpcStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1B, 0x38, 0x20));
        });

        _ipcClient.OnDisconnected += () => Dispatcher.Invoke(() =>
        {
            IpcStatusBadge.Text = "Rust Host IPC: Disconnected";
            IpcStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26)); // Orange
            IpcStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x2A, 0x2A, 0x2A));
        });

        // Pipe received input packets from full-duplex IPC stream to injection service
        _ipcClient.OnInputPacketReceived += (packet) => _inputService.ProcessAndInject(packet);

        _telemetryTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(500)
        };
        _telemetryTimer.Tick += UpdateTelemetry;

        PreviewKeyDown += OnPreviewKeyDown;
        Loaded += OnWindowLoaded;
        Closing += OnWindowClosing;
    }

    private void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        EnumerateMonitors();
        EnumerateFpsOptions();
        Log("[INIT] FreeRemote Windows Screen Capture & Remote Input Module Initialized.");

        // Start continuous background auto-reconnect loop immediately on startup (1.5s interval)
        _ipcClient.StartAutoConnect();
    }

    private void EnumerateMonitors()
    {
        MonitorComboBox.Items.Clear();
        var screens = WFormScreen.AllScreens;

        for (int i = 0; i < screens.Length; i++)
        {
            var s = screens[i];
            var pt = new POINT { X = s.Bounds.Left + 10, Y = s.Bounds.Top + 10 };
            IntPtr hMon = MonitorFromPoint(pt, 2 /* MONITOR_DEFAULTTONEAREST */);

            string name = $"Display {i + 1} ({s.Bounds.Width}x{s.Bounds.Height}){(s.Primary ? " [Primary]" : "")}";
            var item = new MonitorItem
            {
                HMonitor = hMon,
                DisplayName = name
            };
            MonitorComboBox.Items.Add(item);
        }

        if (MonitorComboBox.Items.Count > 0)
            MonitorComboBox.SelectedIndex = 0;
    }

    private void EnumerateFpsOptions()
    {
        FpsComboBox.Items.Clear();
        FpsComboBox.Items.Add(10);
        FpsComboBox.Items.Add(15);
        FpsComboBox.Items.Add(30);
        FpsComboBox.SelectedIndex = 1; // Default 15 FPS
    }

    private void AllowRemoteControlCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        _inputService.IsRemoteControlAllowed = AllowRemoteControlCheckBox.IsChecked == true;
    }

    private void RevokeControlButton_Click(object sender, RoutedEventArgs e)
    {
        _inputService.EmergencyStop();
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        // Local emergency stop shortcut: Escape or Pause immediately revokes remote input
        if (e.Key == Key.Escape || e.Key == Key.Pause)
        {
            if (_inputService.IsRemoteControlAllowed)
            {
                _inputService.EmergencyStop();
                e.Handled = true;
            }
        }
    }

    private void OnRemoteControlAllowedChanged(bool allowed)
    {
        Dispatcher.Invoke(() =>
        {
            AllowRemoteControlCheckBox.IsChecked = allowed;
            RevokeControlButton.IsEnabled = allowed;

            if (allowed)
            {
                RemoteControlStatusBadge.Text = "Remote Control: Active (Allowed)";
                RemoteControlStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0x91, 0x00)); // Amber
                RemoteControlStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x3E, 0x27, 0x00));
            }
            else
            {
                RemoteControlStatusBadge.Text = "Remote Control: Disabled";
                RemoteControlStatusBadge.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xAA, 0xAA, 0xAA));
                RemoteControlStatusBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x2A, 0x2A, 0x2A));
            }

            _indicatorWindow?.SetRemoteControlActive(allowed);
        });
    }

    private void StartButton_Click(object sender, RoutedEventArgs e)
    {
        if (MonitorComboBox.SelectedItem is not MonitorItem selectedMon)
        {
            Log("[ERROR] No display monitor selected.");
            return;
        }

        int targetFps = FpsComboBox.SelectedItem is int fps ? fps : 15;

        StartButton.IsEnabled = false;
        MonitorComboBox.IsEnabled = false;
        FpsComboBox.IsEnabled = false;
        StopButton.IsEnabled = true;

        Log($"[START] Owner explicitly initiated screen sharing on '{selectedMon.DisplayName}' at {targetFps} FPS.");

        if (!_ipcClient.IsConnected)
        {
            Log("[WARN] Local Rust Host IPC is currently disconnected. Frames will forward automatically as soon as host is connected.");
        }

        // 1. Show Persistent Topmost Sharing Indicator
        _indicatorWindow = new SharingIndicatorWindow();
        _indicatorWindow.OnStopRequested += () => Dispatcher.Invoke(StopSharing);
        _indicatorWindow.OnStopRemoteControlRequested += () => _inputService.EmergencyStop();
        _indicatorWindow.SetRemoteControlActive(_inputService.IsRemoteControlAllowed);
        _indicatorWindow.UpdateStatus($"Sharing '{selectedMon.DisplayName}' ({ScreenCaptureService.TargetWidth}x{ScreenCaptureService.TargetHeight} downscaled)");
        _indicatorWindow.Show();

        // 2. Start WGC Capture
        try
        {
            _captureService.StartCapture(selectedMon.HMonitor, targetFps);
            _telemetryTimer.Start();
        }
        catch (Exception ex)
        {
            Log($"[ERROR] Failed to start capture: {ex.Message}");
            StopSharing();
        }
    }

    private void StopButton_Click(object sender, RoutedEventArgs e)
    {
        StopSharing();
    }

    private void StopSharing()
    {
        if (!_captureService.IsCapturing) return;

        Log("[STOP] User requested stop screen sharing.");
        _telemetryTimer.Stop();

        _captureService.StopCapture();
        // Keep the IPC connection alive to avoid unnecessary reconnect cycles

        if (_indicatorWindow != null)
        {
            _indicatorWindow.Close();
            _indicatorWindow = null;
        }

        StartButton.IsEnabled = true;
        MonitorComboBox.IsEnabled = true;
        FpsComboBox.IsEnabled = true;
        StopButton.IsEnabled = false;

        FpsText.Text = "0.0";
        BandwidthText.Text = "0.0 KB/s";
    }

    private void OnFrameReady(byte[] packet)
    {
        // Pipe packet over IPC to local Rust host
        _ipcClient.SendFrame(packet);
    }

    private void OnCaptureStopped()
    {
        Dispatcher.Invoke(() =>
        {
            StartButton.IsEnabled = true;
            MonitorComboBox.IsEnabled = true;
            FpsComboBox.IsEnabled = true;
            StopButton.IsEnabled = false;
        });
    }

    private void UpdateTelemetry(object? sender, EventArgs e)
    {
        FpsText.Text = _captureService.CurrentFps.ToString("F1");
        FrameSizeText.Text = $"{_captureService.AverageFrameSizeKb:F1} KB";
        BandwidthText.Text = $"{_captureService.BandwidthKbps / 8.0:F1} KB/s ({_captureService.BandwidthKbps / 1024.0:F2} Mbps)";
        FramesSentText.Text = _captureService.TotalFramesSent.ToString();
    }

    private void Log(string message)
    {
        Dispatcher.InvokeAsync(() =>
        {
            string line = $"[{DateTime.Now:HH:mm:ss.fff}] {message}\r\n";
            LogTextBox.AppendText(line);
            LogTextBox.ScrollToEnd();
        });
    }

    private void OnWindowClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _inputService.EmergencyStop();
        StopSharing();
        _captureService.Dispose();
        _ipcClient.Dispose();
    }
}
