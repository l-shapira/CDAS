using System.Runtime.InteropServices;
static class NativeMethods { [DllImport("Native.dll")] public static extern int start_server(string url); }
