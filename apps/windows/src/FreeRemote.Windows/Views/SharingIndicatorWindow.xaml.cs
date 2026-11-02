using System;
using System.Windows;
using System.Windows.Media;

namespace FreeRemote.Windows.Views;

public partial class SharingIndicatorWindow : Window
{
    public event Action? OnStopRequested;
    public event Action? OnStopRemoteControlRequested;

    public bool IsRemoteControlIndicatorActive { get; private set; }

    public SharingIndicatorWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        // Position at top-center of primary screen
        double screenWidth = SystemParameters.PrimaryScreenWidth;
        Left = (screenWidth - Width) / 2.0;
        Top = 16.0;
    }

    public void UpdateStatus(string message)
    {
        Dispatcher.Invoke(() =>
        {
            StatusText.Text = message;
        });
    }

    public void SetRemoteControlActive(bool active)
    {
        IsRemoteControlIndicatorActive = active;
        Dispatcher.Invoke(() =>
        {
            if (active)
            {
                RemoteControlBadge.Visibility = Visibility.Visible;
                StopRemoteControlButton.Visibility = Visibility.Visible;
                IndicatorBorder.BorderBrush = new SolidColorBrush(Color.FromRgb(0xFF, 0x91, 0x00)); // Amber warning
            }
            else
            {
                RemoteControlBadge.Visibility = Visibility.Collapsed;
                StopRemoteControlButton.Visibility = Visibility.Collapsed;
                IndicatorBorder.BorderBrush = new SolidColorBrush(Color.FromRgb(0xD3, 0x2F, 0x2F)); // Red
            }
        });
    }

    private void StopRemoteControlButton_Click(object sender, RoutedEventArgs e)
    {
        OnStopRemoteControlRequested?.Invoke();
    }

    private void StopButton_Click(object sender, RoutedEventArgs e)
    {
        OnStopRequested?.Invoke();
    }
}
