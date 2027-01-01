using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.ServiceProcess;
using System.Windows.Forms;
using FileGuard.Ui;

namespace FileGuard
{
    internal static class Program
    {
        /// <summary>
        /// No arguments: the main window. --action and --blocked: the password window for the given files.
        /// --unprotect-all: used by the uninstaller. --recover: for a forgotten password.
        /// </summary>
        [STAThread]
        private static int Main(string[] args)
        {
            string command = args.Length > 0 ? args[0] : "";
            if (command == "--service")
            {
                ServiceBase.Run(new Service());
                return 0;
            }
            return RunWindow(command, new List<string>(args).GetRange(Math.Min(1, args.Length), Math.Max(0, args.Length - 1)));
        }

        // Kept apart so that the service never loads the window libraries.
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunWindow(string command, List<string> paths)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            switch (command)
            {
                case "--action":
                case "--blocked":
                    Application.Run(new ActionForm(paths, command == "--blocked"));
                    return 0;
                case "--unprotect-all":
                    return UnprotectAll();
                case "--recover":
                    Reply reply = Worker.Send(null, new Request { Operation = Operation.Recover });
                    if (Worker.Report(null, reply)) MessageBox.Show(reply.Message, "FileGuard");
                    return reply.Ok ? 0 : 1;
                default:
                    Application.Run(new MainForm(delegate (Request request) { return Client.Send(request, null); }));
                    return 0;
            }
        }

        private static int UnprotectAll()
        {
            Reply status = Client.Send(new Request { Operation = Operation.Status }, null);
            if (status.Ok && status.Lines.Contains("password\t0")) return 0;
            while (true)
            {
                string password = PasswordDialog.Ask(null, "Remove all protection, so that FileGuard can be uninstalled.\nYour files stay where they are.");
                if (password == null) return 1;
                if (Worker.Report(null, Worker.Send(null, new Request { Operation = Operation.UnprotectAll, Password = password }))) return 0;
            }
        }
    }
}
