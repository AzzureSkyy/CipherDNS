using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace CipherDNS;

/// <summary>
/// Makes it harder to read or tamper with CipherDNS's memory while HTTPS scrubbing holds a session key:
/// a deny rule on the process object (no memory read/write, no remote threads, no handle duplication or suspend for
/// other processes) plus Windows process mitigations (no DLLs from network shares or untrusted folders, no legacy
/// extension points). It cannot stop SYSTEM / debug-privileged tools or a kernel driver, and it is skipped under a debugger.
/// Mitigations are one-way for the lifetime of the process; the access rule is applied once.
/// </summary>
static class ProcessHardening
{
    const int DaclSecurityInformation = 4;
    // PROCESS_CREATE_THREAD | VM_OPERATION | VM_READ | VM_WRITE | DUP_HANDLE | SUSPEND_RESUME
    const int DeniedProcessRights = 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0800;
    const int ProcessExtensionPointDisablePolicy = 6;
    const int ProcessImageLoadPolicy = 10;

    static bool applied;

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetProcessMitigationPolicy(int policy, ref uint buffer, UIntPtr length);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetKernelObjectSecurity(IntPtr handle, int info, byte[]? descriptor, int length, out int needed);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetKernelObjectSecurity(IntPtr handle, int info, byte[] descriptor);

    public static void Apply(Action<string>? log)
    {
        if (applied) return;
        applied = true;
        if (Debugger.IsAttached || Environment.GetEnvironmentVariable("CIPHERDNS_NO_HARDEN") == "1") return;

        var steps = new List<string>();
        try { if (DenyRemoteAccess()) steps.Add("process memory protected from other processes"); } catch { }
        // ImageLoad: no remote images, no low-integrity images, prefer System32. ExtensionPoint: no legacy hooks.
        if (Mitigate(ProcessImageLoadPolicy, 0b111)) steps.Add("image-load restrictions");
        if (Mitigate(ProcessExtensionPointDisablePolicy, 1)) steps.Add("extension points disabled");
        log?.Invoke(steps.Count > 0 ? "Process hardening on: " + string.Join(", ", steps) + "." : "Process hardening unavailable on this system.");
    }

    static bool Mitigate(int policy, uint flags)
    {
        try { return SetProcessMitigationPolicy(policy, ref flags, (UIntPtr)sizeof(uint)); }
        catch { return false; }
    }

    static bool DenyRemoteAccess()
    {
        var self = GetCurrentProcess();
        GetKernelObjectSecurity(self, DaclSecurityInformation, null, 0, out var needed);
        var bytes = new byte[needed];
        if (!GetKernelObjectSecurity(self, DaclSecurityInformation, bytes, needed, out _)) return false;

        var sd = new RawSecurityDescriptor(bytes, 0);
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        sd.DiscretionaryAcl ??= new RawAcl(GenericAcl.AclRevision, 1);
        sd.DiscretionaryAcl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, DeniedProcessRights, everyone, false, null));
        var updated = new byte[sd.BinaryLength];
        sd.GetBinaryForm(updated, 0);
        return SetKernelObjectSecurity(self, DaclSecurityInformation, updated);
    }
}
