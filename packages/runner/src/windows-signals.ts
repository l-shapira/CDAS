/**
 * Obvious Windows-only code in a C# project. A project that uses any of these cannot run anywhere else, so CDAS treats it as a
 * Windows project (built and tested in a Windows container) even when its project file does not say `-windows`.
 * Only things that exist on Windows alone are listed. Calls that merely check the OS, and hard-coded paths, are not signals.
 */
export interface WindowsSignal { id: string; label: string; pattern: RegExp }

/** Windows system libraries that P/Invoke (DllImport / LibraryImport) can name. */
const WINDOWS_DLLS = "user32|kernel32|gdi32|gdiplus|shell32|advapi32|ole32|oleaut32|ntdll|winmm|comctl32|comdlg32|shlwapi|wininet|winhttp|ws2_32|iphlpapi|setupapi|dwmapi|uxtheme|imm32|version|psapi|crypt32|wintrust|secur32|netapi32|user32\\.dll|d3d11|dxgi|d3dcompiler_47|powrprof|wtsapi32|taskschd";

export const WINDOWS_SIGNALS: readonly WindowsSignal[] = [
  { id: "winforms", label: "Windows Forms (System.Windows.Forms)", pattern: /^\s*(?:global\s+)?using\s+(?:static\s+)?System\.Windows\.Forms\b/m },
  { id: "wpf", label: "WPF (System.Windows, PresentationFramework)", pattern: /^\s*(?:global\s+)?using\s+System\.Windows(?:\.(?:Controls|Media|Input|Data|Markup|Shapes|Documents|Interop|Threading|Navigation|Automation|Ink))?\s*;/m },
  { id: "pinvoke", label: "a call into a Windows system library (DllImport or LibraryImport)", pattern: new RegExp(`\\[\\s*(?:DllImport|LibraryImport)\\s*\\(\\s*(?:@)?"(?:${WINDOWS_DLLS})(?:\\.dll)?"`, "im") },
  { id: "registry", label: "the Windows registry (Microsoft.Win32.Registry)", pattern: /\b(?:Microsoft\.Win32\.)?Registry(?:Key)?\.(?:LocalMachine|CurrentUser|ClassesRoot|Users|CurrentConfig|OpenBaseKey|GetValue|SetValue)\b|^\s*using\s+Microsoft\.Win32\s*;/m },
  { id: "supported-os-windows", label: "an attribute that marks code as Windows-only ([SupportedOSPlatform(\"windows\")])", pattern: /\[\s*(?:assembly:\s*)?(?:System\.Runtime\.Versioning\.)?SupportedOSPlatform\s*\(\s*"windows/i },
  { id: "windows-services", label: "Windows services or event log (System.ServiceProcess, EventLog)", pattern: /^\s*using\s+System\.(?:ServiceProcess|Diagnostics\.EventLog)\b|\bServiceBase\b|\bnew\s+EventLog\s*\(/m },
  { id: "wmi", label: "Windows Management Instrumentation (System.Management)", pattern: /^\s*using\s+System\.Management\b/m },
  { id: "dpapi", label: "Windows data protection (ProtectedData, DPAPI)", pattern: /\bProtectedData\.(?:Protect|Unprotect)\b/ },
  { id: "com-interop", label: "Windows COM (ComImport, Marshal.GetActiveObject)", pattern: /\[\s*ComImport\b|\bMarshal\.GetActiveObject\b|\bActivator\.CreateInstance\s*\(\s*Type\.GetTypeFromProgID\b/ },
  { id: "windows-runtime", label: "Windows Runtime APIs (Windows.UI, Windows.Storage, Windows.Media)", pattern: /^\s*using\s+Windows\.(?:UI|Storage|Media|Devices|Graphics|Foundation|ApplicationModel)\b/m },
];

/** The first Windows signal in a source file, with its 1-based line, or null. */
export function windowsSignalIn(text: string): { signal: WindowsSignal; line: number } | null {
  for (const signal of WINDOWS_SIGNALS) {
    const m = signal.pattern.exec(text);
    if (m) return { signal, line: text.slice(0, m.index).split("\n").length };
  }
  return null;
}
