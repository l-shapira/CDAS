using System.Runtime.InteropServices;

namespace Shop.Interop;

public static unsafe partial class Native
{
    [DllImport("libpricing.dll", EntryPoint = "price")]
    public static extern int Price(int sku);

    [DllImport("kernel32")]
    private static extern IntPtr LoadLibrary(string name);

    [LibraryImport("libtax", EntryPoint = "tax")]
    public static partial int Tax(int x);

    public static void Run(byte* p)
    {
        delegate* unmanaged<int, int> fn = null;
        fixed (byte* q = new byte[4]) { }
        Span<int> s = stackalloc int[4];
        var h = NativeLibrary.Load("native");
        var d = Marshal.GetDelegateForFunctionPointer<Action>(IntPtr.Zero);
    }
}
