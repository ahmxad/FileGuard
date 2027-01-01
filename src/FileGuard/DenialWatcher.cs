using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Xml;

namespace FileGuard
{
    /// <summary>
    /// Learns from the Windows Security log that a delete, rename or move was refused, notes it in the
    /// activity log and, if it came from Explorer, opens the password window for that user.
    /// Protection does not depend on this: the files are safe even if it never runs.
    /// </summary>
    internal sealed class DenialWatcher : IDisposable
    {
        // Refused (failure keyword) requests to open a file.
        private const string Query = "*[System[(EventID=4656) and band(Keywords,4503599627370496)]] and *[EventData[Data[@Name='ObjectType']='File']]";
        private const int DeleteAccess = 0x10000;
        private const int MaxPaths = 50;
        private const int MaxCommandLine = 30000;

        // Explorer may try several times for one key press, and sends one event per selected item.
        private static readonly TimeSpan Settle = TimeSpan.FromMilliseconds(700);
        private static readonly TimeSpan Quiet = TimeSpan.FromSeconds(3);

        private readonly Guard guard;
        private readonly EventLogWatcher watcher;
        private readonly object sync = new object();
        private readonly Dictionary<uint, Attempt> attempts = new Dictionary<uint, Attempt>();
        private readonly Dictionary<string, DateTime> logged = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        /// <summary>What one signed-in session has tried, and the password window it has open.</summary>
        private sealed class Attempt
        {
            public readonly List<string> Paths = new List<string>();
            public Timer Timer;
            public bool Busy;
        }

        public DenialWatcher(Guard guard)
        {
            this.guard = guard;
            watcher = new EventLogWatcher(new EventLogQuery("Security", PathType.LogName, Query));
            watcher.EventRecordWritten += OnEvent;
            watcher.Enabled = true;
        }

        public void Dispose()
        {
            watcher.Dispose();
        }

        private void OnEvent(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                if (e.EventRecord == null) return;
                using (e.EventRecord) OnDenied(e.EventRecord.ToXml());
            }
            // One unreadable event must not stop the service.
            catch (EventLogException) { }
            catch (XmlException) { }
            catch (FormatException) { }
        }

        private void OnDenied(string xml)
        {
            Dictionary<string, string> data = Parse(xml);
            string path, mask, user, domain, program, process;
            if (!data.TryGetValue("ObjectName", out path) || !data.TryGetValue("AccessMask", out mask)) return;
            if ((ParseHex(mask) & DeleteAccess) == 0 || !guard.IsProtected(path)) return;
            data.TryGetValue("SubjectUserName", out user);
            data.TryGetValue("SubjectDomainName", out domain);
            data.TryGetValue("ProcessName", out program);
            data.TryGetValue("ProcessId", out process);

            lock (sync)
            {
                DateTime last;
                bool repeated = logged.TryGetValue(user + path, out last) && DateTime.UtcNow - last < Quiet;
                if (logged.Count > 1000) logged.Clear();
                logged[user + path] = DateTime.UtcNow;
                if (!repeated) guard.Store.Log(domain + "\\" + user, "Blocked", "Delete, rename or move with " + Paths.Name(program ?? ""), path);

                if (!guard.Store.Popup || !IsExplorer(program)) return;
                uint session;
                if (!ProcessIdToSessionId((uint)ParseHex(process), out session)) return;
                Attempt attempt;
                if (!attempts.TryGetValue(session, out attempt)) attempts[session] = attempt = new Attempt();
                if (attempt.Busy) return;
                if (attempt.Paths.Count < MaxPaths && !attempt.Paths.Contains(path)) attempt.Paths.Add(path);
                if (attempt.Timer == null) attempt.Timer = new Timer(delegate { Prompt(session, attempt); }, null, Settle, TimeSpan.FromMilliseconds(-1));
            }
        }

        private static bool IsExplorer(string program)
        {
            string explorer = Environment.ExpandEnvironmentVariables(@"%SystemRoot%\explorer.exe");
            return string.Equals(program, explorer, StringComparison.OrdinalIgnoreCase);
        }

        internal static Dictionary<string, string> Parse(string xml)
        {
            XmlDocument document = new XmlDocument();
            document.LoadXml(xml);
            Dictionary<string, string> data = new Dictionary<string, string>();
            foreach (XmlNode node in document.GetElementsByTagName("Data"))
            {
                XmlAttribute name = node.Attributes["Name"];
                if (name != null) data[name.Value] = node.InnerText;
            }
            return data;
        }

        private static int ParseHex(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            return text.StartsWith("0x")
                ? int.Parse(text.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                : int.Parse(text, CultureInfo.InvariantCulture);
        }

        private void Prompt(uint session, Attempt attempt)
        {
            List<string> paths;
            lock (sync)
            {
                attempt.Busy = true;
                attempt.Timer.Dispose();
                attempt.Timer = null;
                paths = new List<string>(attempt.Paths);
                attempt.Paths.Clear();
            }
            try
            {
                using (Process window = OpenWindow(session, CommandLine(paths))) window.WaitForExit();
                Thread.Sleep(Quiet);
            }
            catch (Win32Exception e) { guard.Store.Log("FileGuard", "Failed", "Open password window", e.Message); }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            finally
            {
                lock (sync) attempt.Busy = false;
            }
        }

        private static string CommandLine(List<string> paths)
        {
            // File names cannot contain quotation marks, and a protected path never ends in a backslash.
            StringBuilder line = new StringBuilder("\"" + Assembly.GetExecutingAssembly().Location + "\" --blocked");
            foreach (string path in paths)
            {
                if (line.Length + path.Length > MaxCommandLine) break;
                line.Append(" \"").Append(path).Append('"');
            }
            return line.ToString();
        }

        /// <summary>Starts this program as the user of that session, with no more rights than they have.</summary>
        private static Process OpenWindow(uint session, string commandLine)
        {
            IntPtr token, environment = IntPtr.Zero;
            if (!WTSQueryUserToken(session, out token)) throw new Win32Exception();
            try
            {
                if (!CreateEnvironmentBlock(out environment, token, false)) throw new Win32Exception();
                StartupInfo startup = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)), Desktop = @"winsta0\default" };
                ProcessInfo info;
                const uint unicodeEnvironment = 0x400;
                if (!CreateProcessAsUserW(token, null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false, unicodeEnvironment, environment, null, ref startup, out info))
                    throw new Win32Exception();
                try { return Process.GetProcessById(info.ProcessId); }
                finally
                {
                    Native.CloseHandle(info.Thread);
                    Native.CloseHandle(info.Process);
                }
            }
            finally
            {
                if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment);
                Native.CloseHandle(token);
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo
        {
            public int Size;
            public string Reserved, Desktop, Title;
            public int X, Y, Width, Height, CharsX, CharsY, Fill, Flags;
            public short Show, Reserved2Size;
            public IntPtr Reserved2, Input, Output, Error;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInfo
        {
            public IntPtr Process, Thread;
            public int ProcessId, ThreadId;
        }

        [DllImport("kernel32.dll")]
        private static extern bool ProcessIdToSessionId(uint process, out uint session);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint session, out IntPtr token);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

        [DllImport("userenv.dll")]
        private static extern bool DestroyEnvironmentBlock(IntPtr environment);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUserW(IntPtr token, string application, StringBuilder commandLine, IntPtr processSecurity, IntPtr threadSecurity,
            bool inheritHandles, uint flags, IntPtr environment, string folder, ref StartupInfo startup, out ProcessInfo process);
    }
}
