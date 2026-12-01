using System.ComponentModel;
using System.Diagnostics;

namespace LinuxMailRelay365;

internal static class ExchangePowerShell
{
    internal static string Resolve()
    {
        foreach(string root in new[]{Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)}.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if(string.IsNullOrWhiteSpace(root)||!Path.IsPathFullyQualified(root))continue;
            string path=Path.Combine(root,"PowerShell","7","pwsh.exe");
            if(File.Exists(path))return path;
        }
        return "pwsh.exe";
    }

    internal static Process Start(ProcessStartInfo psi)
    {
        if(psi.FileName.Equals("pwsh.exe",StringComparison.OrdinalIgnoreCase))psi.FileName=Resolve();
        try { return Process.Start(psi)??throw new IOException("PowerShell 7 did not start."); }
        catch(Win32Exception ex)
        {
            string guidance=ex.NativeErrorCode switch {
                2 or 3=>"PowerShell 7 (pwsh.exe) was not found. Install an approved PowerShell 7 or make its executable available on PATH.",
                5 or 1260 or 577=>"Windows denied or blocked PowerShell 7. Ask your administrator to review AppLocker, WDAC or application permissions. Do not bypass security policy.",
                740=>"Windows requested elevation. Use an approved PowerShell installation; automatic elevation is not attempted.",
                _=>"Windows could not launch PowerShell 7."
            };
            throw new IOException(guidance+" Native error "+ex.NativeErrorCode+".",ex);
        }
    }

    internal static async Task EnsureAvailableAsync()
    {
        var psi=new ProcessStartInfo(Resolve()){UseShellExecute=false,CreateNoWindow=true};
        foreach(string arg in new[]{"-NoLogo","-NoProfile","-NonInteractive","-Command",
            "if ($PSVersionTable.PSVersion.Major -lt 7) { exit 8 }; if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) { exit 9 }; exit 0"})
            psi.ArgumentList.Add(arg);
        using var p=Start(psi);
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(35));
        try{await p.WaitForExitAsync(timeout.Token);}
        catch(OperationCanceledException)
        {
            try{if(!p.HasExited)p.Kill();}catch(InvalidOperationException){}catch(Win32Exception){}
            throw new IOException("PowerShell / Exchange module preflight timed out. No cloud operation started.");
        }
        if(p.ExitCode==9)throw new InvalidOperationException("ExchangeOnlineManagement is missing in PowerShell 7. Install the approved module for CurrentUser (Install-Module ExchangeOnlineManagement -Scope CurrentUser) and retry.");
        if(p.ExitCode!=0)throw new InvalidOperationException("PowerShell 7 preflight failed (exit "+p.ExitCode+"). Review local execution policy or installation.");
    }

    internal static string Guidance(Exception ex) => ex is Win32Exception w
        ? "Windows could not start the Exchange process (native error "+w.NativeErrorCode+"). Check PowerShell 7 and your organization's execution policy."
        : ex is InvalidOperationException or ArgumentException or IOException ? ex.Message
        : "Operation could not be verified ("+ex.GetType().Name+"). Inspect the current configuration before retrying.";
}
