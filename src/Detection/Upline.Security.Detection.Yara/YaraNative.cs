using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Upline.Security.Common;

namespace Upline.Security.Detection.Yara;

/// <summary>
/// Liaison minimale avec l'API C de libyara 4.1 (voir third_party/libyara/README.md).
/// La disposition des structures YR_RULE / YR_META correspond à la série 4.0–4.2 ; la DLL
/// est vérifiée par empreinte SHA-256 avant tout chargement.
/// </summary>
internal static unsafe partial class YaraNative
{
    public const string LibraryName = "libyara";

    /// <summary>Empreinte de la seule libyara acceptée (YARA 4.1.1 win-x64).</summary>
    public const string ExpectedWindowsSha256 = "4105b190bb25387440764f110c113c3488c38e805b90537a883cf2448ffa405f";

    public const int ErrorSuccess = 0;
    public const int CallbackContinue = 0;
    public const int CallbackMsgRuleMatching = 1;
    public const int MetaFlagsLastInRule = 1;
    public const int MetaTypeInteger = 1;
    public const int MetaTypeString = 2;
    public const int MetaTypeBoolean = 3;
    public const int ScanFlagsFastMode = 1;

    // Disposition YARA 4.1 (x64) : YR_RULE { int32 flags; int32 num_atoms; char* identifier; char* tags; YR_META* metas; ... }
    public const int RuleIdentifierOffset = 8;
    public const int RuleMetasOffset = 24;

    // YR_META { char* identifier; char* string; int64 integer; int32 type; int32 flags; } (32 octets)
    public const int MetaSize = 32;

    private static IntPtr _handle;
    private static string? _loadError;
    private static int _resolverInstalled;

    /// <summary>Charge et vérifie la bibliothèque une seule fois. Renvoie false avec la raison si elle est indisponible.</summary>
    public static bool TryLoad(out string? error)
    {
        if (Interlocked.Exchange(ref _resolverInstalled, 1) == 0)
        {
            _loadError = LoadVerified();
            if (_loadError is null)
            {
                NativeLibrary.SetDllImportResolver(typeof(YaraNative).Assembly, Resolve);
            }
        }

        error = _loadError;
        return _loadError is null;
    }

    private static string? LoadVerified()
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
        {
            return "libyara n'est fournie que pour Windows x64.";
        }

        var path = Path.Combine(AppContext.BaseDirectory, LibraryName + ".dll");
        if (!File.Exists(path))
        {
            return $"{LibraryName}.dll introuvable à côté de l'agent.";
        }

        var actual = Sha256Hash.FromBytes(SHA256.HashData(File.ReadAllBytes(path)));
        if (!string.Equals(actual, ExpectedWindowsSha256, StringComparison.Ordinal))
        {
            return $"{LibraryName}.dll refusée : empreinte inattendue ({actual[..12]}…).";
        }

        try
        {
            _handle = NativeLibrary.Load(path);
            return null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException)
        {
            return $"Chargement de {LibraryName}.dll impossible : {ex.Message}";
        }
    }

    private static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath) =>
        libraryName == LibraryName ? _handle : IntPtr.Zero;

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_initialize();

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_finalize();

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_compiler_create(out IntPtr compiler);

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void yr_compiler_destroy(IntPtr compiler);

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void yr_compiler_set_callback(
        IntPtr compiler,
        delegate* unmanaged[Cdecl]<int, byte*, int, IntPtr, byte*, IntPtr, void> callback,
        IntPtr userData);

    /// <summary>Renvoie le nombre d'erreurs de compilation.</summary>
    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_compiler_add_string(IntPtr compiler, byte* rules, byte* nameSpace);

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_compiler_get_rules(IntPtr compiler, out IntPtr rules);

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_rules_destroy(IntPtr rules);

    [LibraryImport(LibraryName)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int yr_rules_scan_mem(
        IntPtr rules,
        byte* buffer,
        nuint bufferSize,
        int flags,
        delegate* unmanaged[Cdecl]<IntPtr, int, IntPtr, IntPtr, int> callback,
        IntPtr userData,
        int timeoutSeconds);

    public static string? ReadString(IntPtr pointer) => pointer == IntPtr.Zero ? null : Marshal.PtrToStringUTF8(pointer);
}
