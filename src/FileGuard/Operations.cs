using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace FileGuard
{
    /// <summary>
    /// File work for approved requests. Protected files are handled as SYSTEM. Anything outside a
    /// protected folder is opened as the person who asked, so they gain no access they did not have.
    /// </summary>
    internal sealed class Operations
    {
        private const int BufferSize = 1024 * 1024;

        private readonly WindowsIdentity caller;
        private readonly Action<string> progress;
        private readonly Action<string> rememberTemp;
        private readonly List<string> created = new List<string>();
        private DateTime lastProgress;

        public Operations(WindowsIdentity caller, Action<string> progress, Action<string> rememberTemp)
        {
            this.caller = caller;
            this.progress = progress;
            this.rememberTemp = rememberTemp;
        }

        /// <summary>Deletes everything it can and lists what it could not, such as files in use.</summary>
        public void Delete(string path, List<string> failures)
        {
            Native.FileInfo info = Native.GetInfo(path);
            Delete(path, info.Attributes, info.IsFolder, failures);
        }

        private bool Delete(string path, FileAttributes attributes, bool isFolder, List<string> failures)
        {
            bool empty = true;
            if (isFolder)
            {
                foreach (Native.Entry child in Native.Children(path))
                    empty &= Delete(Paths.Join(path, child.Name), child.Attributes, child.IsFolder, failures);
                if (!empty) return false;
            }

            Report("Deleting " + Paths.Name(path));
            bool readOnly = (attributes & FileAttributes.ReadOnly) != 0;
            try
            {
                if (readOnly) Native.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
                // A folder link is removed as a folder. What it points to is not touched.
                if ((attributes & FileAttributes.Directory) != 0) Native.RemoveFolder(path);
                else Native.DeleteFile(path);
                return true;
            }
            catch (Win32Exception e)
            {
                failures.Add(e.Message);
                try { if (readOnly) Native.SetAttributes(path, attributes); }
                catch (Win32Exception) { }
                return false;
            }
        }

        /// <summary>Moves an item to another protected folder, or out of protection to an ordinary one.</summary>
        public void Move(string path, string folder, bool toProtected, List<string> failures)
        {
            if (Paths.IsWithin(folder, path)) throw new GuardException("A folder cannot be moved into itself: " + path);
            string target = NewPath(folder, Paths.Name(path));

            if (string.Equals(Paths.Volume(path), Paths.Volume(folder), StringComparison.OrdinalIgnoreCase))
            {
                if (toProtected)
                {
                    Native.Move(path, target, false);
                    return;
                }
                // Opened as the caller to prove they may write there, and held so the folder cannot be swapped.
                using (SafeFileHandle held = As(caller, delegate
                {
                    return Native.Open(folder, Native.ReadData | Native.WriteData | Native.AppendData, Native.ShareRead | Native.ShareWrite);
                }))
                {
                    if (!string.Equals(Native.FinalPath(held, folder), folder, StringComparison.OrdinalIgnoreCase))
                        throw new GuardException("The destination changed. Try again: " + folder);
                    Native.Move(path, target, false);
                    Protector.Release(target, caller.User);
                }
                return;
            }

            WindowsIdentity writer = toProtected ? null : caller;
            try
            {
                Copy(path, target, null, writer);
                if (toProtected) Protector.Lock(target);
            }
            catch
            {
                RemoveCreated(writer);
                throw;
            }
            created.Clear();
            // Only now, with a complete and compared copy on the other drive, is the original removed.
            Delete(path, failures);
        }

        /// <summary>Copies an item into a protected folder. The original stays where it is.</summary>
        public void Add(string source, string folder)
        {
            string target = NewPath(folder, Paths.Name(source));
            if (Paths.IsWithin(folder, source)) throw new GuardException("A folder cannot be copied into itself: " + source);
            try
            {
                Copy(source, target, caller, null);
                Protector.Lock(target);
            }
            catch
            {
                RemoveCreated(null);
                throw;
            }
            created.Clear();
        }

        /// <summary>Swaps in new contents in one step. The old file is intact until the new one is complete.</summary>
        public void Replace(string path, string source)
        {
            Native.FileInfo old = Native.GetInfo(path);
            if ((old.Attributes & FileAttributes.Directory) != 0 || old.IsLink) throw new GuardException("Only files can be replaced: " + path);

            string temp = TempName(Paths.Parent(path));
            try
            {
                CopyFile(source, temp, caller, null);
                Protector.Lock(temp);
                if ((old.Attributes & FileAttributes.ReadOnly) != 0) Native.SetAttributes(path, old.Attributes & ~FileAttributes.ReadOnly);
                Native.Move(temp, path, true);
            }
            catch
            {
                RemoveCreated(null);
                if (Native.Exists(path)) Native.SetAttributes(path, old.Attributes);
                throw;
            }
            finally
            {
                rememberTemp("");
            }
        }

        private static string NewPath(string folder, string name)
        {
            string target = Paths.Join(folder, name);
            if (Native.Exists(target)) throw new GuardException("There is already an item with this name: " + target);
            return target;
        }

        private static string TempName(string folder)
        {
            return Paths.Join(folder, "~fg" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".tmp");
        }

        private void Copy(string source, string target, WindowsIdentity reader, WindowsIdentity writer)
        {
            Native.FileInfo info = As(reader, delegate { return Native.GetInfo(source); });
            if (info.IsLink) throw new GuardException("Links cannot be copied or moved to another drive: " + source);
            if (info.IsFolder)
            {
                As(writer, delegate { Native.CreateFolder(target); return 0; });
                created.Add(target);
                foreach (Native.Entry child in As(reader, delegate { return Native.Children(source); }))
                    Copy(Paths.Join(source, child.Name), Paths.Join(target, child.Name), reader, writer);
                return;
            }

            // A name of its own until it is complete, so a half-written file is never mistaken for a good one.
            string temp = TempName(Paths.Parent(target));
            try
            {
                CopyFile(source, temp, reader, writer);
                As(writer, delegate { Native.Move(temp, target, false); return 0; });
                created[created.Count - 1] = target;
            }
            finally
            {
                if (writer == null) rememberTemp("");
            }
        }

        private void CopyFile(string source, string target, WindowsIdentity reader, WindowsIdentity writer)
        {
            if (writer == null) rememberTemp(target);
            using (SafeFileHandle from = As(reader, delegate { return Native.Open(source, Native.ReadData | Native.ReadAttributes, Native.ShareRead, Native.OpenExisting, reader != null); }))
            {
                Native.FileInfo info = Native.GetInfo(from, source);
                if ((info.Attributes & FileAttributes.Directory) != 0) throw new GuardException("Choose a file, not a folder: " + source);

                uint access = Native.ReadData | Native.WriteData | Native.ReadAttributes | Native.WriteAttributes;
                using (SafeFileHandle to = As(writer, delegate { return Native.Open(target, access, 0, Native.CreateNew, false); }))
                {
                    created.Add(target);
                    using (FileStream input = new FileStream(from, FileAccess.Read, 1))
                    using (FileStream output = new FileStream(to, FileAccess.ReadWrite, 1))
                    {
                        string name = Paths.Name(source);
                        byte[] buffer = new byte[BufferSize];
                        long done = 0;
                        for (int read; (read = input.Read(buffer, 0, buffer.Length)) > 0;)
                        {
                            output.Write(buffer, 0, read);
                            done += read;
                            Report("Copying " + name + ": " + (info.Size == 0 ? 100 : done * 100 / info.Size) + "%");
                        }
                        Native.Flush(to, target);

                        // shortcut: small files may be compared from memory, not the disk. Unbuffered reads would catch a failing disk.
                        input.Position = 0;
                        output.Position = 0;
                        byte[] copy = new byte[BufferSize];
                        long compared = 0;
                        while (true)
                        {
                            int a = Fill(input, buffer), b = Fill(output, copy);
                            bool same = a == b;
                            for (int i = 0; same && i < a; i++) same = buffer[i] == copy[i];
                            if (!same) throw new GuardException("The copy does not match the original: " + source);
                            if (a == 0) break;
                            compared += a;
                            Report("Checking " + name + ": " + compared * 100 / Math.Max(1, info.Size) + "%");
                        }
                        if (compared != done) throw new GuardException("The file changed while it was being copied: " + source);
                        Native.CopyTimes(from, to);
                    }
                }
                const FileAttributes kept = FileAttributes.Hidden | FileAttributes.ReadOnly | FileAttributes.Archive | FileAttributes.System;
                FileAttributes attributes = info.Attributes & kept;
                if (attributes != 0) As(writer, delegate { Native.SetAttributes(target, attributes); return 0; });
            }
        }

        private static int Fill(Stream stream, byte[] buffer)
        {
            int total = 0;
            for (int read; total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0;) total += read;
            return total;
        }

        /// <summary>
        /// Cleans up after a failed copy. Removes only what this operation made itself; a folder that
        /// someone else has put something into stays.
        /// </summary>
        private void RemoveCreated(WindowsIdentity writer)
        {
            created.Reverse();
            foreach (string path in created)
            {
                try
                {
                    As(writer, delegate
                    {
                        if (Native.GetInfo(path).IsFolder) Native.RemoveFolder(path);
                        else { Native.SetAttributes(path, FileAttributes.Normal); Native.DeleteFile(path); }
                        return 0;
                    });
                }
                catch (Win32Exception) { }
            }
            created.Clear();
        }

        private static T As<T>(WindowsIdentity who, Func<T> action)
        {
            if (who == null) return action();
            using (who.Impersonate()) return action();
        }

        private void Report(string text)
        {
            if ((DateTime.UtcNow - lastProgress).TotalMilliseconds < 250) return;
            lastProgress = DateTime.UtcNow;
            progress(text);
        }
    }
}
