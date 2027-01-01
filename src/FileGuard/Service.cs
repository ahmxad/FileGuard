using System;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;

namespace FileGuard
{
    /// <summary>The background service. It listens on a local pipe and passes requests to <see cref="Guard"/>.</summary>
    internal sealed class Service : ServiceBase
    {
        public const string Name = "FileGuard";
        private const int Listeners = 4;

        private Guard guard;
        private DenialWatcher watcher;

        public Service()
        {
            ServiceName = Name;
        }

        protected override void OnStart(string[] args)
        {
            // Windows gives up on services that start slowly, so the work happens on its own thread.
            // An error there ends the process; Windows then restarts it, and files stay protected meanwhile.
            StartThread(Run);
        }

        protected override void OnStop()
        {
            if (watcher != null) watcher.Dispose();
            if (guard != null) guard.Dispose();
        }

        private void Run()
        {
            Native.SetPrivileges(true);
            string folder = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            guard = new Guard(new Store(Path.Combine(folder, "Data")));
            guard.Start();
            for (int i = 0; i < Listeners; i++) StartThread(Listen);
            try { watcher = new DenialWatcher(guard); }
            // Without the Security log there is no password popup and no "Blocked" entry. Protection still works.
            catch (EventLogException e) { guard.Store.Log("FileGuard", "Failed", "Read the Windows Security log", e.Message); }
        }

        private static void StartThread(ThreadStart start)
        {
            new Thread(start) { IsBackground = true }.Start();
        }

        private void Listen()
        {
            while (true)
            {
                using (NamedPipeServerStream pipe = CreatePipe())
                {
                    try
                    {
                        IAsyncResult waiting = pipe.BeginWaitForConnection(null, null);
                        waiting.AsyncWaitHandle.WaitOne();
                        pipe.EndWaitForConnection(waiting);
                        Serve(pipe);
                    }
                    // A caller that disappears or sends nonsense must not affect anyone else.
                    catch (IOException) { }
                    catch (InvalidDataException) { }
                    catch (ObjectDisposedException) { }
                    catch (ArgumentException) { }
                    catch (FormatException) { }
                    catch (InvalidOperationException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }

        private void Serve(NamedPipeServerStream pipe)
        {
            Request request = Messages.ReadRequest(pipe);
            WindowsIdentity caller = null;
            pipe.RunAsClient(delegate { caller = WindowsIdentity.GetCurrent(); });
            using (caller)
            {
                bool listening = true;
                Reply reply = guard.Handle(request, caller, delegate (string text)
                {
                    // The operation carries on if the window is closed half-way.
                    try { if (listening) Messages.WriteProgress(pipe, text); }
                    catch (IOException) { listening = false; }
                    catch (ObjectDisposedException) { listening = false; }
                    catch (InvalidOperationException) { listening = false; }
                });
                // Copy buffers would otherwise stay in memory until the next request.
                GC.Collect();
                if (!listening) return;
                Messages.Write(pipe, reply);
                pipe.WaitForPipeDrain();
            }
        }

        private static NamedPipeServerStream CreatePipe()
        {
            // No access over the network. Local users may connect, but not add a pipe of the same name.
            PipeSecurity security = new PipeSecurity();
            security.SetSecurityDescriptorSddlForm("D:(D;;FA;;;NU)(A;;FA;;;SY)(A;;0x12019b;;;BU)(A;;0x12019b;;;BA)");
            return new NamedPipeServerStream(Messages.PipeName, PipeDirection.InOut, Listeners, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 0, 0, security);
        }
    }
}
