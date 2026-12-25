using System.Reflection;
using System.Runtime.InteropServices;

namespace SentinelOS.Server.Native;

public sealed class SentinelCoreNative : IDisposable
{
    private const string LibName = "sentinel_core";
    private IntPtr _handle;
    private readonly object _disposeLock = new();
    private bool _disposed;

    static SentinelCoreNative()
    {
        NativeLibrary.SetDllImportResolver(typeof(SentinelCoreNative).Assembly, ResolveLibrary);
    }

    private static IntPtr ResolveLibrary(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != LibName)
        {
            return IntPtr.Zero;
        }

        var candidates = new List<string>();
        var envLib = Environment.GetEnvironmentVariable("SENTINEL_CORE_LIB");
        if (!string.IsNullOrWhiteSpace(envLib))
        {
            candidates.Add(envLib);
        }

        candidates.Add(Path.Combine(AppContext.BaseDirectory, "libsentinel_core.so"));
        candidates.Add(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "lib", "libsentinel_core.so")));

        foreach (var startDir in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            var dir = new DirectoryInfo(startDir);
            for (int i = 0; i < 8 && dir != null; i++)
            {
                candidates.Add(Path.Combine(dir.FullName, "build", "cpp", "libsentinel_core.so"));
                candidates.Add(Path.Combine(dir.FullName, "lib", "libsentinel_core.so"));
                dir = dir.Parent;
            }
        }

        candidates.Add("/opt/sentinel-os-lite/lib/libsentinel_core.so");
        candidates.Add("/usr/local/lib/libsentinel_core.so");

        foreach (var path in candidates)
        {
            if (File.Exists(path) && NativeLibrary.TryLoad(path, out var handle))
            {
                return handle;
            }
        }

        return NativeLibrary.TryLoad(libraryName, assembly, searchPath, out var fallback) ? fallback : IntPtr.Zero;
    }

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_create();

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void sentinel_destroy(IntPtr handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_collect_snapshot_json(IntPtr handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_detect_zombies_json(IntPtr handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int sentinel_fim_add_watch(IntPtr handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string path);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int sentinel_fim_remove_watch(IntPtr handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string path);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_fim_poll_events_json(IntPtr handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_fim_stat_hash_json([MarshalAs(UnmanagedType.LPUTF8Str)] string path);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_run_syscall_demo_json();

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sentinel_get_device_specs_json();

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void sentinel_free_string(IntPtr ptr);

    public SentinelCoreNative()
    {
        _handle = sentinel_create();
        if (_handle == IntPtr.Zero)
        {
            throw new InvalidOperationException("Failed to initialize C++ sentinel_core handle.");
        }
    }

    private static string ConsumeJson(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero)
        {
            return "{}";
        }
        try
        {
            return Marshal.PtrToStringUTF8(ptr) ?? "{}";
        }
        finally
        {
            sentinel_free_string(ptr);
        }
    }

    public string CollectSnapshotJson()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ConsumeJson(sentinel_collect_snapshot_json(_handle));
    }

    public string DetectZombiesJson()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ConsumeJson(sentinel_detect_zombies_json(_handle));
    }

    public bool AddFimWatch(string path)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return sentinel_fim_add_watch(_handle, path) == 1;
    }

    public bool RemoveFimWatch(string path)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return sentinel_fim_remove_watch(_handle, path) == 1;
    }

    public string PollFimEventsJson()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ConsumeJson(sentinel_fim_poll_events_json(_handle));
    }

    public string StatHashJson(string path)
    {
        return ConsumeJson(sentinel_fim_stat_hash_json(path));
    }

    public string RunSyscallDemoJson()
    {
        return ConsumeJson(sentinel_run_syscall_demo_json());
    }

    public string GetDeviceSpecsJson()
    {
        return ConsumeJson(sentinel_get_device_specs_json());
    }

    public void Dispose()
    {
        lock (_disposeLock)
        {
            if (_disposed) return;
            _disposed = true;
            if (_handle != IntPtr.Zero)
            {
                sentinel_destroy(_handle);
                _handle = IntPtr.Zero;
            }
        }
    }
}
