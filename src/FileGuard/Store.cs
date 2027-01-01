using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Text;
using System.Text.RegularExpressions;

namespace FileGuard
{
    /// <summary>Protecting and Removing mark unfinished work that the next start completes.</summary>
    internal enum RootState { Protecting, Active, Removing }

    internal sealed class Root
    {
        public string Id;
        public RootState State;
        public string Path;
    }

    /// <summary>
    /// Settings, saved permissions and the activity log. They live in the program folder because ordinary
    /// users could create a fake folder in ProgramData before FileGuard is installed.
    /// </summary>
    internal sealed class Store
    {
        private const int MaxLogBytes = 1024 * 1024;

        private readonly string folder;
        private readonly object logLock = new object();

        public string PasswordHash = "";
        public bool Popup = true;
        public int AuditChanged;
        public string TempFile = "";
        public readonly List<Root> Roots = new List<Root>();

        public Store(string folder)
        {
            this.folder = folder;
            DirectorySecurity systemOnly = new DirectorySecurity();
            systemOnly.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)");
            Directory.CreateDirectory(folder, systemOnly);
            if (!File.Exists(SettingsPath)) return;

            foreach (string line in File.ReadAllLines(SettingsPath, Encoding.UTF8))
            {
                string[] parts = line.Split('\t');
                switch (parts[0])
                {
                    case "password": PasswordHash = parts[1]; break;
                    case "popup": Popup = parts[1] == "1"; break;
                    case "audit": AuditChanged = int.Parse(parts[1]); break;
                    case "temp": TempFile = parts[1]; break;
                    case "root":
                        Roots.Add(new Root { Id = parts[1], State = (RootState)Enum.Parse(typeof(RootState), parts[2]), Path = parts[3] });
                        break;
                }
            }
        }

        private string SettingsPath { get { return Path.Combine(folder, "settings.txt"); } }

        private string LogPath { get { return Path.Combine(folder, "activity.log"); } }

        /// <summary>Replaces the settings file in one step, so a power cut leaves the old or the new one.</summary>
        public void Save()
        {
            StringBuilder text = new StringBuilder();
            text.AppendLine("password\t" + PasswordHash);
            text.AppendLine("popup\t" + (Popup ? "1" : "0"));
            text.AppendLine("audit\t" + AuditChanged);
            text.AppendLine("temp\t" + TempFile);
            foreach (Root root in Roots) text.AppendLine("root\t" + root.Id + "\t" + root.State + "\t" + root.Path);
            WriteFlushed(SettingsPath + ".new", delegate (TextWriter writer) { writer.Write(text.ToString()); });
            Native.Move(SettingsPath + ".new", SettingsPath, true);
        }

        public void WriteBackup(string id, Action<TextWriter> write)
        {
            WriteFlushed(BackupPath(id), write);
        }

        public TextReader OpenBackup(string id)
        {
            // Without saved permissions, items get what their parent folder gives new files.
            if (!File.Exists(BackupPath(id))) return new StringReader("");
            return new StreamReader(BackupPath(id), Encoding.UTF8);
        }

        public void DeleteBackup(string id)
        {
            File.Delete(BackupPath(id));
        }

        private string BackupPath(string id)
        {
            return Path.Combine(folder, id + ".permissions");
        }

        private static void WriteFlushed(string path, Action<TextWriter> write)
        {
            using (FileStream stream = new FileStream(path, FileMode.Create))
            {
                StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false));
                write(writer);
                writer.Flush();
                Native.Flush(stream.SafeFileHandle, path);
            }
        }

        /// <summary>Never throws: a full disk must not turn a finished operation into a failed one.</summary>
        public void Log(string user, string result, string action, string path)
        {
            // Parts of this come from any local user. A line break or tab there could fake another entry.
            string[] fields = { DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), user, result, action, path };
            for (int i = 0; i < fields.Length; i++) fields[i] = Regex.Replace(fields[i] ?? "", @"[\p{C}\p{Zl}\p{Zp}]", " ");
            try
            {
                lock (logLock)
                {
                    FileInfo file = new FileInfo(LogPath);
                    if (file.Exists && file.Length > MaxLogBytes)
                    {
                        File.Delete(LogPath + ".old");
                        file.MoveTo(LogPath + ".old");
                    }
                    File.AppendAllText(LogPath, string.Join("\t", fields) + Environment.NewLine);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        /// <summary>The newest entries, newest first.</summary>
        public List<string> ReadLog(int count)
        {
            lock (logLock)
            {
                List<string> lines = new List<string>();
                foreach (string path in new[] { LogPath + ".old", LogPath })
                    if (File.Exists(path)) lines.AddRange(File.ReadAllLines(path));
                lines.Reverse();
                return lines.Count > count ? lines.GetRange(0, count) : lines;
            }
        }
    }
}
