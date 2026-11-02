using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;
using WinRT;

namespace FreeRemote.Windows.Capture;

[StructLayout(LayoutKind.Sequential)]
public struct D3D11_TEXTURE2D_DESC
{
    public uint Width;
    public uint Height;
    public uint MipLevels;
    public uint ArraySize;
    public int Format; // DXGI_FORMAT_B8G8R8A8_UNORM = 87
    public uint SampleCount;
    public uint SampleQuality;
    public int Usage; // D3D11_USAGE_STAGING = 3
    public uint BindFlags; // 0
    public uint CPUAccessFlags; // D3D11_CPU_ACCESS_READ = 0x20000
    public uint MiscFlags; // 0
}

[StructLayout(LayoutKind.Sequential)]
public struct D3D11_MAPPED_SUBRESOURCE
{
    public IntPtr pData;
    public uint RowPitch;
    public uint DepthPitch;
}

[ComImport]
[Guid("A9B3D012-3DF2-4EE3-B8D1-8695F457D3C1")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IDirect3DDxgiInterfaceAccess
{
    int GetInterface(in Guid iid, out IntPtr pInterface);
}

[ComImport]
[Guid("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IGraphicsCaptureItemInterop
{
    int CreateForWindow(IntPtr appWindow, in Guid riid, out IntPtr result);
    int CreateForMonitor(IntPtr monitor, in Guid riid, out IntPtr result);
}

public static class Direct3D11Helper
{
    private static readonly Guid Texture2DGuid = new("6f15aaf2-d208-4e89-9ab4-489535d34f9c");
    private static readonly Guid DxgiDeviceGuid = new("54ec77fa-1377-44e6-8c32-88fd5f44c84c");
    private static readonly Guid DxgiInterfaceAccessGuid = new("A9B3D012-3DF2-4EE3-B8D1-8695F457D3C1");
    private static readonly Guid CaptureItemInteropGuid = new("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356");
    private static readonly Guid CaptureItemGuid = new("79C3F95B-31F7-4EC2-A464-632EF5D30760");

    [DllImport("d3d11.dll", EntryPoint = "D3D11CreateDevice", CallingConvention = CallingConvention.StdCall)]
    private static extern int D3D11CreateDevice(
        IntPtr pAdapter, int driverType, IntPtr Software, uint Flags,
        IntPtr pFeatureLevels, uint FeatureLevels, uint SDKVersion,
        out IntPtr ppDevice, out int pFeatureLevel, out IntPtr ppImmediateContext);

    [DllImport("d3d11.dll", EntryPoint = "CreateDirect3D11DeviceFromDXGIDevice", CallingConvention = CallingConvention.StdCall)]
    private static extern int CreateDirect3D11DeviceFromDXGIDevice(IntPtr dxgiDevice, out IntPtr graphicsDevice);

    [DllImport("api-ms-win-core-winrt-string-l1-1-0.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern int WindowsCreateString([MarshalAs(UnmanagedType.LPWStr)] string sourceString, int length, out IntPtr hstring);

    [DllImport("api-ms-win-core-winrt-l1-1-0.dll")]
    private static extern int RoGetActivationFactory(IntPtr activatableClassId, in Guid iid, out IntPtr factory);

    public static (IntPtr d3dDevice, IntPtr context, IDirect3DDevice winrtDevice) CreateD3DDevice()
    {
        // D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20
        int hr = D3D11CreateDevice(IntPtr.Zero, 1, IntPtr.Zero, 0x20, IntPtr.Zero, 0, 7, out IntPtr d3dDevice, out _, out IntPtr context);
        if (hr != 0) throw new InvalidOperationException($"D3D11CreateDevice failed with hr=0x{hr:X8}");

        Marshal.QueryInterface(d3dDevice, in DxgiDeviceGuid, out IntPtr dxgiDevice);
        try
        {
            hr = CreateDirect3D11DeviceFromDXGIDevice(dxgiDevice, out IntPtr pInspectable);
            if (hr != 0) throw new InvalidOperationException($"CreateDirect3D11DeviceFromDXGIDevice failed with hr=0x{hr:X8}");

            var winrtDevice = MarshalInterface<IDirect3DDevice>.FromAbi(pInspectable);
            return (d3dDevice, context, winrtDevice);
        }
        finally
        {
            if (dxgiDevice != IntPtr.Zero) Marshal.Release(dxgiDevice);
        }
    }

    public static GraphicsCaptureItem CreateCaptureItemForMonitor(IntPtr hMonitor)
    {
        WindowsCreateString("Windows.Graphics.Capture.GraphicsCaptureItem", "Windows.Graphics.Capture.GraphicsCaptureItem".Length, out IntPtr hstring);
        try
        {
            int hr = RoGetActivationFactory(hstring, in CaptureItemInteropGuid, out IntPtr factory);
            if (hr != 0) throw new InvalidOperationException($"RoGetActivationFactory failed with hr=0x{hr:X8}");

            var interop = (IGraphicsCaptureItemInterop)Marshal.GetObjectForIUnknown(factory);
            hr = interop.CreateForMonitor(hMonitor, in CaptureItemGuid, out IntPtr itemPtr);
            Marshal.Release(factory);
            if (hr != 0) throw new InvalidOperationException($"CreateForMonitor failed with hr=0x{hr:X8}");

            return MarshalInterface<GraphicsCaptureItem>.FromAbi(itemPtr);
        }
        finally
        {
            // hstring automatically managed or let system free on process exit
        }
    }

    public static unsafe IntPtr CreateStagingTexture(IntPtr d3dDevice, int width, int height)
    {
        var desc = new D3D11_TEXTURE2D_DESC
        {
            Width = (uint)width,
            Height = (uint)height,
            MipLevels = 1,
            ArraySize = 1,
            Format = 87, // DXGI_FORMAT_B8G8R8A8_UNORM
            SampleCount = 1,
            SampleQuality = 0,
            Usage = 3, // D3D11_USAGE_STAGING
            BindFlags = 0,
            CPUAccessFlags = 0x20000, // D3D11_CPU_ACCESS_READ
            MiscFlags = 0
        };

        IntPtr* devVtbl = *(IntPtr**)d3dDevice;
        var createTexture2D = (delegate* unmanaged[Stdcall]<IntPtr, in D3D11_TEXTURE2D_DESC, IntPtr, out IntPtr, int>)devVtbl[5];
        int hr = createTexture2D(d3dDevice, in desc, IntPtr.Zero, out IntPtr stagingPtr);
        if (hr != 0) throw new InvalidOperationException($"CreateTexture2D staging failed with hr=0x{hr:X8}");
        return stagingPtr;
    }

    public static unsafe byte[]? CopyAndEncodeJpeg(
        IntPtr context,
        IntPtr stagingTexture,
        IDirect3DSurface surface,
        int srcWidth,
        int srcHeight,
        int targetWidth,
        int targetHeight,
        ImageCodecInfo jpegCodec,
        EncoderParameters encParams)
    {
        var winRtObj = (IWinRTObject)surface;
        IntPtr pSurfaceUnknown = winRtObj.NativeObject.ThisPtr;

        int qiHr = Marshal.QueryInterface(pSurfaceUnknown, in DxgiInterfaceAccessGuid, out IntPtr pDxgiAccess);
        if (qiHr != 0) return null;

        IntPtr pTexture = IntPtr.Zero;
        try
        {
            var dxgiAccess = (IDirect3DDxgiInterfaceAccess)Marshal.GetObjectForIUnknown(pDxgiAccess);
            dxgiAccess.GetInterface(in Texture2DGuid, out pTexture);
        }
        finally
        {
            Marshal.Release(pDxgiAccess);
        }

        if (pTexture == IntPtr.Zero) return null;

        IntPtr* ctxVtbl = *(IntPtr**)context;
        var copyResource = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, void>)ctxVtbl[47];
        var map = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint, int, uint, D3D11_MAPPED_SUBRESOURCE*, int>)ctxVtbl[14];
        var unmap = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint, void>)ctxVtbl[15];

        try
        {
            // Copy GPU surface to CPU-readable staging texture
            copyResource(context, stagingTexture, pTexture);
        }
        finally
        {
            Marshal.Release(pTexture);
        }

        D3D11_MAPPED_SUBRESOURCE mapped;
        int mapHr = map(context, stagingTexture, 0, 1 /* D3D11_MAP_READ */, 0, &mapped);
        if (mapHr != 0) return null;

        try
        {
            using var srcBmp = new Bitmap(srcWidth, srcHeight, (int)mapped.RowPitch, PixelFormat.Format32bppRgb, mapped.pData);
            using var downscaled = new Bitmap(targetWidth, targetHeight, PixelFormat.Format32bppRgb);
            using (var g = Graphics.FromImage(downscaled))
            {
                g.InterpolationMode = InterpolationMode.Bilinear;
                g.DrawImage(srcBmp, 0, 0, targetWidth, targetHeight);
            }

            using var ms = new MemoryStream();
            downscaled.Save(ms, jpegCodec, encParams);
            return ms.ToArray();
        }
        finally
        {
            unmap(context, stagingTexture, 0);
        }
    }
}
