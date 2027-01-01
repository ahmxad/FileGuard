using System;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace FileGuard
{
    internal static class Client
    {
        private const string NotRunning = "The FileGuard service is not running. Your files are still protected. Restart the computer to use FileGuard.";

        /// <summary>Sends one request to the service and waits for the result.</summary>
        public static Reply Send(Request request, Action<string> progress)
        {
            try
            {
                using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", Messages.PipeName, PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation))
                {
                    pipe.Connect(3000);
                    CheckServer(pipe.SafePipeHandle);
                    Messages.Write(pipe, request);
                    return Messages.ReadReply(pipe, progress);
                }
            }
            catch (TimeoutException) { return new Reply { Message = NotRunning }; }
            catch (IOException) { return new Reply { Message = "The connection to the FileGuard service was lost. Check the activity log to see what was completed." }; }
            catch (UnauthorizedAccessException) { return new Reply { Message = NotRunning }; }
            catch (GuardException e) { return new Reply { Message = e.Message }; }
        }

        /// <summary>
        /// Another program could open a pipe with the same name to collect passwords. Only the process
        /// that Windows itself started as the FileGuard service is trusted.
        /// </summary>
        private static void CheckServer(SafePipeHandle pipe)
        {
            uint server;
            if (!GetNamedPipeServerProcessId(pipe, out server) || server == 0 || server != ServiceProcessId())
                throw new GuardException(NotRunning);
        }

        private static uint ServiceProcessId()
        {
            IntPtr manager = OpenSCManagerW(null, null, 1 /* connect */);
            if (manager == IntPtr.Zero) throw new GuardException(NotRunning);
            IntPtr service = OpenServiceW(manager, Service.Name, 4 /* query status */);
            try
            {
                ServiceStatus status;
                uint needed;
                if (service == IntPtr.Zero || !QueryServiceStatusEx(service, 0, out status, (uint)Marshal.SizeOf(typeof(ServiceStatus)), out needed))
                    throw new GuardException(NotRunning);
                return status.ProcessId;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(manager);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatus
        {
            public uint Type, State, Controls, ExitCode, SpecificExitCode, CheckPoint, WaitHint, ProcessId, Flags;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManagerW(string machine, string database, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);

        [DllImport("advapi32.dll")]
        private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus status, uint size, out uint needed);

        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);
    }
}
