using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Windows Service Control Manager attribution and safe stop support.
/// A single svchost.exe can host dozens of services, so both per-resource Restart Manager
/// hints and process-wide SCM enumeration are used.
/// </summary>
public static class WindowsServiceManager
{
    private const int InitialEnumBufferSize = 256 * 1024;
    private const int MaximumEnumBufferSize = 32 * 1024 * 1024;

    // Services whose termination is known to destabilize the session or the OS.
    private static readonly HashSet<string> ProtectedServiceNames =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "RpcSs",
            "RpcEptMapper",
            "DcomLaunch",
            "LSM",
            "SamSs",
            "Winlogon",
            "Power",
            "ProfSvc",
            "BrokerInfrastructure",
            "SystemEventsBroker",
            "gpsvc",
            "Schedule",
            "Themes",
            "Winmgmt",
            "EventLog",
            "SecurityHealthService",
            "WdBoot",
            "WdFilter",
            "WdNisDrv",
            "WdNisSvc",
            "WinDefend"
        };

    public static bool IsProtectedService(string serviceName)
        => ProtectedServiceNames.Contains(serviceName);

    /// <summary>
    /// Enumerates active Win32 services once and groups them by hosting process ID.
    /// </summary>
    public static Dictionary<int, List<ServiceInfo>> GetActiveServicesByProcessId()
    {
        var result = new Dictionary<int, List<ServiceInfo>>();
        IntPtr scm = NativeMethods.OpenSCManagerW(
            null,
            null,
            NativeMethods.SC_MANAGER_CONNECT | NativeMethods.SC_MANAGER_ENUMERATE_SERVICE);

        if (scm == IntPtr.Zero)
        {
            return result;
        }

        try
        {
            int bufferSize = InitialEnumBufferSize;

            for (int attempt = 0; attempt < 6 && bufferSize <= MaximumEnumBufferSize; attempt++)
            {
                IntPtr buffer = IntPtr.Zero;

                try
                {
                    buffer = Marshal.AllocHGlobal(bufferSize);

                    bool ok = NativeMethods.EnumServicesStatusExW(
                        scm,
                        NativeMethods.SC_ENUM_PROCESS_INFO,
                        NativeMethods.SERVICE_WIN32,
                        NativeMethods.SERVICE_ACTIVE,
                        buffer,
                        bufferSize,
                        out int bytesNeeded,
                        out int servicesReturned,
                        IntPtr.Zero,
                        null);

                    if (!ok)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error is NativeMethods.ERROR_MORE_DATA or NativeMethods.ERROR_INSUFFICIENT_BUFFER)
                        {
                            bufferSize = Math.Max(bufferSize * 2, bytesNeeded + (64 * 1024));
                            continue;
                        }

                        return result;
                    }

                    int entrySize = Marshal.SizeOf<NativeMethods.ENUM_SERVICE_STATUS_PROCESSW>();
                    if (entrySize <= 0)
                    {
                        return result;
                    }

                    for (int index = 0; index < servicesReturned; index++)
                    {
                        IntPtr entryPointer = IntPtr.Add(buffer, index * entrySize);
                        var entry = Marshal.PtrToStructure<NativeMethods.ENUM_SERVICE_STATUS_PROCESSW>(entryPointer);

                        string name = Marshal.PtrToStringUni(entry.lpServiceName)?.Trim() ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(name))
                        {
                            continue;
                        }

                        string displayName = Marshal.PtrToStringUni(entry.lpDisplayName)?.Trim() ?? name;
                        int processId = unchecked((int)entry.ServiceStatusProcess.dwProcessId);
                        if (processId <= 0)
                        {
                            continue;
                        }

                        bool isProtected = IsProtectedService(name);
                        bool canStop = !isProtected &&
                                       (entry.ServiceStatusProcess.dwControlsAccepted &
                                        NativeMethods.SERVICE_ACCEPT_STOP) != 0 &&
                                       entry.ServiceStatusProcess.dwCurrentState == NativeMethods.SERVICE_RUNNING;

                        var info = new ServiceInfo
                        {
                            Name = name,
                            DisplayName = displayName,
                            ProcessId = processId,
                            CanStop = canStop,
                            IsProtected = isProtected,
                            State = entry.ServiceStatusProcess.dwCurrentState
                        };

                        if (!result.TryGetValue(processId, out List<ServiceInfo>? list))
                        {
                            list = new List<ServiceInfo>();
                            result[processId] = list;
                        }

                        if (!list.Any(existing =>
                                string.Equals(existing.Name, info.Name, StringComparison.OrdinalIgnoreCase)))
                        {
                            list.Add(info);
                        }
                    }

                    return result;
                }
                finally
                {
                    if (buffer != IntPtr.Zero)
                    {
                        Marshal.FreeHGlobal(buffer);
                    }
                }
            }
        }
        catch
        {
            // SCM enumeration is best-effort; lock detection must continue without it.
        }
        finally
        {
            NativeMethods.CloseServiceHandle(scm);
        }

        return result;
    }

    /// <summary>
    /// Attaches service attribution to every detected process. Restart Manager service
    /// short names are enriched through QueryServiceConfigW; NT/module/CWD locks use
    /// the process-wide SCM lookup.
    /// </summary>
    public static bool AttachAttribution(
        Dictionary<int, LockedProcessInfo> processMap,
        ICollection<string> warnings)
    {
        bool performed = false;

        try
        {
            Dictionary<int, List<ServiceInfo>> byProcess = GetActiveServicesByProcessId();
            performed = true;

            foreach (LockedProcessInfo info in processMap.Values)
            {
                if (byProcess.TryGetValue(info.ProcessId, out List<ServiceInfo>? services))
                {
                    foreach (ServiceInfo service in services)
                    {
                        AddUnique(info, service);
                    }
                }

                if (!string.IsNullOrWhiteSpace(info.RestartManagerServiceName))
                {
                    ServiceInfo? rmService = GetServiceInfo(info.RestartManagerServiceName!);
                    if (rmService is not null)
                    {
                        AddUnique(info, rmService);
                    }
                    else
                    {
                        AddUnique(info, new ServiceInfo
                        {
                            Name = info.RestartManagerServiceName!,
                            DisplayName = info.RestartManagerServiceName!,
                            ProcessId = info.ProcessId,
                            CanStop = !IsProtectedService(info.RestartManagerServiceName!)
                        });
                    }
                }
            }
        }
        catch (Exception ex)
        {
            warnings.Add("Windows Service attribution failed: " + ex.Message);
        }

        return performed;
    }

    public static ServiceInfo? GetServiceInfo(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return null;
        }

        IntPtr scm = NativeMethods.OpenSCManagerW(null, null, NativeMethods.SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            return null;
        }

        IntPtr service = IntPtr.Zero;

        try
        {
            service = NativeMethods.OpenServiceW(
                scm,
                serviceName,
                NativeMethods.SERVICE_QUERY_CONFIG | NativeMethods.SERVICE_QUERY_STATUS);

            if (service == IntPtr.Zero)
            {
                return null;
            }

            string displayName = QueryDisplayName(service) ?? serviceName;
            NativeMethods.SERVICE_STATUS_PROCESS? status = QueryStatus(service);
            bool isProtected = IsProtectedService(serviceName);
            bool canStop = false;
            uint state = 0;

            if (status is NativeMethods.SERVICE_STATUS_PROCESS statusValue)
            {
                state = statusValue.dwCurrentState;
                canStop = !isProtected &&
                          (statusValue.dwControlsAccepted & NativeMethods.SERVICE_ACCEPT_STOP) != 0 &&
                          statusValue.dwCurrentState == NativeMethods.SERVICE_RUNNING;
            }

            return new ServiceInfo
            {
                Name = serviceName,
                DisplayName = displayName,
                CanStop = canStop,
                IsProtected = isProtected,
                State = state
            };
        }
        catch
        {
            return null;
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                NativeMethods.CloseServiceHandle(service);
            }

            NativeMethods.CloseServiceHandle(scm);
        }
    }

    public static OperationOutcome StopService(string serviceName, int? expectedHostPid = null)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return OperationOutcome.Fail("No Windows service name was supplied.");
        }

        if (IsProtectedService(serviceName))
        {
            return OperationOutcome.Fail(
                $"The Windows service {serviceName} is marked as OS-critical and cannot be stopped by CoreFixKit.");
        }

        IntPtr scm = NativeMethods.OpenSCManagerW(null, null, NativeMethods.SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            return OperationOutcome.Fail(
                "Could not open the Service Control Manager: " +
                NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ".");
        }

        IntPtr service = IntPtr.Zero;

        try
        {
            service = NativeMethods.OpenServiceW(
                scm,
                serviceName,
                NativeMethods.SERVICE_STOP | NativeMethods.SERVICE_QUERY_STATUS);

            if (service == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                string hint = error == NativeMethods.ERROR_ACCESS_DENIED
                    ? " Restart CoreFixKit as Administrator."
                    : string.Empty;

                return OperationOutcome.Fail(
                    $"Could not open the service {serviceName}: {NativeMethods.FormatWin32Error(error)}.{hint}");
            }

            NativeMethods.SERVICE_STATUS_PROCESS? before = QueryStatus(service);
            if (before is null)
            {
                return OperationOutcome.Fail(
                    $"Could not query the status of service {serviceName}: " +
                    NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ".");
            }

            if (before.Value.dwCurrentState == NativeMethods.SERVICE_STOPPED)
            {
                return OperationOutcome.Ok($"The service {serviceName} is already stopped.", 0);
            }

            if (expectedHostPid is null || before.Value.dwProcessId != (uint)expectedHostPid.Value)
                return OperationOutcome.Fail("The service host changed or is unverified. Rescan before stopping it.");

            if ((before.Value.dwControlsAccepted & NativeMethods.SERVICE_ACCEPT_STOP) == 0)
            {
                return OperationOutcome.Fail(
                    $"The service {serviceName} does not accept Stop control messages.");
            }

            var status = new NativeMethods.SERVICE_STATUS();
            if (!NativeMethods.ControlService(
                    service,
                    NativeMethods.SERVICE_CONTROL_STOP,
                    ref status))
            {
                return OperationOutcome.Fail(
                    $"The Service Control Manager rejected the stop request for {serviceName}: " +
                    NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ".");
            }

            for (int attempt = 0; attempt < 40; attempt++)
            {
                Thread.Sleep(250);
                NativeMethods.SERVICE_STATUS_PROCESS? current = QueryStatus(service);

                if (current is null)
                    return OperationOutcome.Fail("Service stop was requested, but its status could not be verified.");
                if (current.Value.dwCurrentState == NativeMethods.SERVICE_STOPPED)
                {
                    bool recorded = ActionLog.Default.Record(
                        ActionKinds.ServiceStop,
                        serviceName,
                        "Service stopped through the Service Control Manager.",
                        ActionUndoKinds.ServiceStart);

                    return ActionLog.WithRecordResult(OperationOutcome.Ok(
                        $"Stopped Windows service {serviceName}. Its host process should release the lock.",
                        1), recorded);
                }
            }

            bool pendingRecorded = ActionLog.Default.Record(
                ActionKinds.ServiceStop,
                serviceName,
                "Stop requested; the service is still in STOP_PENDING.");

            return OperationOutcome.Fail(
                $"Stop requested for Windows service {serviceName}. The service is still stopping (STOP_PENDING); " +
                "rescan the target in a few seconds." + (pendingRecorded ? "" : " Journal write failed."),
                1);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail($"Could not stop Windows service {serviceName}: {ex.Message}");
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                NativeMethods.CloseServiceHandle(service);
            }

            NativeMethods.CloseServiceHandle(scm);
        }
    }

    /// <summary>
    /// Starts a service again. Used by the action journal to reverse a recorded
    /// <see cref="ActionKinds.ServiceStop"/> entry.
    /// </summary>
    public static OperationOutcome StartService(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return OperationOutcome.Fail("No Windows service name was supplied.");
        }

        IntPtr scm = NativeMethods.OpenSCManagerW(null, null, NativeMethods.SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            return OperationOutcome.Fail(
                "Could not open the Service Control Manager: " +
                NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ".");
        }

        IntPtr service = IntPtr.Zero;

        try
        {
            service = NativeMethods.OpenServiceW(
                scm,
                serviceName,
                NativeMethods.SERVICE_START | NativeMethods.SERVICE_QUERY_STATUS);

            if (service == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                string hint = error == NativeMethods.ERROR_ACCESS_DENIED
                    ? " Restart CoreFixKit as Administrator."
                    : string.Empty;

                return OperationOutcome.Fail(
                    $"Could not open the service {serviceName}: {NativeMethods.FormatWin32Error(error)}.{hint}");
            }

            NativeMethods.SERVICE_STATUS_PROCESS? before = QueryStatus(service);
            if (before is not null && before.Value.dwCurrentState is
                NativeMethods.SERVICE_RUNNING or NativeMethods.SERVICE_START_PENDING)
            {
                return OperationOutcome.Ok($"The service {serviceName} is already running.", 0);
            }

            if (!NativeMethods.StartServiceW(service, 0, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                return OperationOutcome.Fail(
                    $"The Service Control Manager rejected the start request for {serviceName}: " +
                    NativeMethods.FormatWin32Error(error) + ".");
            }

            for (int attempt = 0; attempt < 40; attempt++)
            {
                Thread.Sleep(250);
                NativeMethods.SERVICE_STATUS_PROCESS? current = QueryStatus(service);

                if (current is not null && current.Value.dwCurrentState == NativeMethods.SERVICE_RUNNING)
                {
                    bool recorded = ActionLog.Default.Record(
                        ActionKinds.ServiceStart,
                        serviceName,
                        "Service started again from the action journal.");

                    return ActionLog.WithRecordResult(OperationOutcome.Ok($"Started Windows service {serviceName}.", 1), recorded);
                }
            }

            return OperationOutcome.Ok(
                $"Start requested for Windows service {serviceName}. The service is still starting (START_PENDING).",
                1);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail($"Could not start Windows service {serviceName}: {ex.Message}");
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                NativeMethods.CloseServiceHandle(service);
            }

            NativeMethods.CloseServiceHandle(scm);
        }
    }

    private static string? QueryDisplayName(IntPtr service)
    {
        int size = 8 * 1024;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = IntPtr.Zero;

            try
            {
                buffer = Marshal.AllocHGlobal(size);

                if (NativeMethods.QueryServiceConfigW(service, buffer, size, out int needed))
                {
                    var config = Marshal.PtrToStructure<NativeMethods.QUERY_SERVICE_CONFIGW>(buffer);
                    string? displayName = Marshal.PtrToStringUni(config.lpDisplayName)?.Trim();
                    return string.IsNullOrWhiteSpace(displayName) ? null : displayName;
                }

                int error = Marshal.GetLastWin32Error();
                if (error != NativeMethods.ERROR_INSUFFICIENT_BUFFER)
                {
                    return null;
                }

                size = Math.Max(size * 2, needed + 1024);
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        return null;
    }

    private static NativeMethods.SERVICE_STATUS_PROCESS? QueryStatus(IntPtr service)
    {
        int size = Marshal.SizeOf<NativeMethods.SERVICE_STATUS_PROCESS>();
        IntPtr buffer = IntPtr.Zero;

        try
        {
            buffer = Marshal.AllocHGlobal(size);

            if (!NativeMethods.QueryServiceStatusEx(
                    service,
                    NativeMethods.SC_STATUS_PROCESS_INFO,
                    buffer,
                    size,
                    out _))
            {
                return null;
            }

            return Marshal.PtrToStructure<NativeMethods.SERVICE_STATUS_PROCESS>(buffer);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static void AddUnique(LockedProcessInfo info, ServiceInfo service)
    {
        if (string.IsNullOrWhiteSpace(service.Name))
        {
            return;
        }

        if (info.Services.Any(existing =>
                string.Equals(existing.Name, service.Name, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        info.Services.Add(service);
    }
}
