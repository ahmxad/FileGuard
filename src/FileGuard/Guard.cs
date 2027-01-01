using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace FileGuard
{
    /// <summary>Decides what is allowed and carries it out. One request that changes files runs at a time.</summary>
    internal sealed class Guard : IDisposable
    {
        private readonly Store store;
        private readonly PasswordGate gate = new PasswordGate();
        private readonly object work = new object();
        private readonly Dictionary<string, SafeFileHandle> pins = new Dictionary<string, SafeFileHandle>();

        public Guard(Store store)
        {
            this.store = store;
        }

        public Store Store { get { return store; } }

        /// <summary>Finishes interrupted work and puts back anything that was changed while the service was off.</summary>
        public void Start()
        {
            lock (work)
            {
                if (store.TempFile != "" && Native.Exists(store.TempFile))
                {
                    try { Native.DeleteFile(store.TempFile); }
                    catch (Win32Exception) { }
                }
                store.TempFile = "";
                foreach (Root root in Snapshot())
                {
                    try { Resume(root, false); }
                    catch (Exception e)
                    {
                        if (!IsExpected(e)) throw;
                        store.Log("FileGuard", "Failed", "Start protection", root.Path + ": " + e.Message);
                    }
                }
                UpdateAudit();
            }
        }

        public void Dispose()
        {
            foreach (SafeFileHandle pin in pins.Values) pin.Close();
            pins.Clear();
        }

        public Reply Handle(Request request, WindowsIdentity caller, Action<string> progress)
        {
            try
            {
                if (request.Operation == Operation.Status) return Status();
                if (request.Operation == Operation.ReadLog) return new Reply { Ok = true, Lines = store.ReadLog(500) };
                if (request.Operation == Operation.Recover) return Recover(caller);
                if (request.Operation == Operation.SetPassword) return SetFirstPassword(request.Argument, caller);

                if (store.PasswordHash == "") throw new GuardException("Set a password first.");
                try { gate.Check(request.Password, store.PasswordHash); }
                catch (GuardException)
                {
                    store.Log(caller.Name, "Wrong password", request.Operation.ToString(), string.Join(", ", request.Paths.ToArray()));
                    throw;
                }
                lock (work) return Run(request, caller, progress);
            }
            catch (Exception e)
            {
                if (!IsExpected(e)) store.Log(caller.Name, "Failed", request.Operation.ToString(), e.ToString().Replace(Environment.NewLine, " "));
                return new Reply { Message = e.Message };
            }
        }

        public bool IsProtected(string path)
        {
            return Find(path) != null;
        }

        private Reply Run(Request request, WindowsIdentity caller, Action<string> progress)
        {
            switch (request.Operation)
            {
                case Operation.ChangePassword:
                    store.PasswordHash = Password.Hash(request.Argument);
                    store.Save();
                    store.Log(caller.Name, "Done", "Change password", "");
                    return new Reply { Ok = true, Message = "The password was changed." };
                case Operation.SetPopup:
                    store.Popup = request.Argument == "1";
                    store.Save();
                    store.Log(caller.Name, "Done", store.Popup ? "Turn password popup on" : "Turn password popup off", "");
                    return new Reply { Ok = true };
                case Operation.UnprotectAll:
                    return UnprotectAll(caller);
            }

            Reply reply = new Reply();
            Operations files = new Operations(caller, progress, RememberTemp);
            int done = 0;
            foreach (string path in request.Operation == Operation.Check ? RootPaths() : request.Paths)
            {
                int before = reply.Lines.Count;
                try { RunOne(request.Operation, path, request.Argument, files, caller, reply.Lines); }
                catch (Exception e)
                {
                    if (!IsExpected(e)) store.Log(caller.Name, "Failed", request.Operation.ToString(), e.ToString().Replace(Environment.NewLine, " "));
                    reply.Lines.Add(e.Message);
                }
                bool ok = reply.Lines.Count == before;
                if (ok) done++;
                string detail = request.Argument == "" ? path : path + " -> " + request.Argument;
                store.Log(caller.Name, ok ? "Done" : "Failed", request.Operation.ToString(), ok ? detail : detail + ": " + reply.Lines[before]);
            }
            reply.Ok = reply.Lines.Count == 0;
            reply.Message = reply.Ok ? "Done." : done + " finished, " + reply.Lines.Count + " could not be completed.";
            return reply;
        }

        private void RunOne(Operation operation, string given, string argument, Operations files, WindowsIdentity caller, List<string> failures)
        {
            if (operation == Operation.Check || operation == Operation.Unprotect)
            {
                Root chosen = store.Roots.Find(delegate (Root r) { return string.Equals(r.Path, given, StringComparison.OrdinalIgnoreCase); });
                if (chosen == null) throw new GuardException("This is not in the list of protected items: " + given);
                if (operation == Operation.Check) Resume(chosen, true);
                else Unprotect(chosen);
                return;
            }

            if (operation == Operation.Add)
            {
                string folder = Paths.Canonical(argument);
                if (Find(folder) == null) throw new GuardException("Choose a protected folder to add to.");
                string source;
                using (caller.Impersonate()) source = Paths.Canonical(given);
                files.Add(source, folder);
                return;
            }

            string path = Paths.Canonical(given);
            if (operation == Operation.Protect)
            {
                Protect(path, caller);
                return;
            }

            Root root = Find(path);
            if (root == null) throw new GuardException("This is not in a protected folder: " + path);
            bool isRoot = string.Equals(root.Path, path, StringComparison.OrdinalIgnoreCase);
            if (isRoot) Unpin(root);
            try
            {
                switch (operation)
                {
                    case Operation.Delete:
                        files.Delete(path, failures);
                        if (isRoot && !Native.Exists(path)) Forget(root);
                        break;
                    case Operation.Rename:
                        Paths.CheckName(argument);
                        string target = Paths.Join(Paths.Parent(path), argument);
                        bool caseOnly = string.Equals(path, target, StringComparison.OrdinalIgnoreCase);
                        if (!caseOnly && Native.Exists(target)) throw new GuardException("There is already an item with this name: " + target);
                        Native.Move(path, target, false);
                        if (isRoot)
                        {
                            root.Path = target;
                            store.Save();
                        }
                        break;
                    case Operation.Move:
                        if (isRoot) throw new GuardException("This is a protected item itself. Remove its protection before moving it: " + path);
                        string folder = Paths.Canonical(argument);
                        if (!Native.GetInfo(folder).IsFolder) throw new GuardException("Choose a folder to move to: " + folder);
                        files.Move(path, folder, Find(folder) != null, failures);
                        break;
                    case Operation.Replace:
                        string source;
                        using (caller.Impersonate()) source = Paths.Canonical(argument);
                        files.Replace(path, source);
                        break;
                    default:
                        throw new GuardException("Unknown request.");
                }
            }
            finally
            {
                if (isRoot && store.Roots.Contains(root)) Pin(root);
            }
        }

        private void Protect(string path, WindowsIdentity caller)
        {
            Paths.CheckCanProtect(path);
            if (Native.GetInfo(path).IsLink) throw new GuardException("This is a link. Protect the folder it points to instead.");
            foreach (Root other in store.Roots)
            {
                if (Paths.IsWithin(path, other.Path)) throw new GuardException("This is already protected: " + path);
                if (Paths.IsWithin(other.Path, path)) throw new GuardException("Remove the protection of " + other.Path + " first. It is inside this folder.");
            }
            // Protected files are readable by everyone here, so only someone who can already read them may do this.
            using (caller.Impersonate()) Native.Open(path, Native.ReadData, Native.ShareAll).Close();

            Root root = new Root { Id = Guid.NewGuid().ToString("N"), State = RootState.Protecting, Path = path };
            // The handle keeps the path from being redirected while permissions are read and set.
            using (Protector.Pin(path))
            {
                try { store.WriteBackup(root.Id, delegate (TextWriter writer) { Protector.Save(path, writer); }); }
                catch
                {
                    store.DeleteBackup(root.Id);
                    throw;
                }
                lock (store.Roots) store.Roots.Add(root);
                store.Save();
                try { Resume(root, true); }
                catch
                {
                    Unprotect(root);
                    throw;
                }
            }
            UpdateAudit();
        }

        /// <summary>Brings one item to the state it should be in. Safe to repeat.</summary>
        private void Resume(Root root, bool checkEverything)
        {
            if (!Native.Exists(root.Path)) throw new GuardException("This was not found. Is its drive connected? " + root.Path);
            if (root.State == RootState.Removing)
            {
                Unprotect(root);
                return;
            }
            Protector.GuardParent(Paths.Parent(root.Path));
            if (checkEverything || root.State == RootState.Protecting || !Protector.IsLocked(root.Path)) Protector.Lock(root.Path);
            if (root.State != RootState.Active)
            {
                root.State = RootState.Active;
                store.Save();
            }
            Pin(root);
        }

        private void Unprotect(Root root)
        {
            if (!Native.Exists(Paths.Volume(root.Path))) throw new GuardException("Connect this drive first, so its files can be restored: " + root.Path);
            if (Native.Exists(root.Path))
            {
                root.State = RootState.Removing;
                store.Save();
                Unpin(root);
                using (TextReader backup = store.OpenBackup(root.Id)) Protector.Restore(root.Path, backup);
            }
            Forget(root);
        }

        /// <summary>Drops an item whose protection is off, or which no longer exists.</summary>
        private void Forget(Root root)
        {
            Unpin(root);
            string parent = Paths.Parent(root.Path);
            bool parentStillUsed = store.Roots.Exists(delegate (Root r)
            {
                return r != root && string.Equals(Paths.Parent(r.Path), parent, StringComparison.OrdinalIgnoreCase);
            });
            if (!parentStillUsed && Native.Exists(parent)) Protector.UnguardParent(parent);
            lock (store.Roots) store.Roots.Remove(root);
            store.Save();
            store.DeleteBackup(root.Id);
            UpdateAudit();
        }

        private Reply UnprotectAll(WindowsIdentity caller)
        {
            Reply reply = new Reply { Ok = true, Message = "All protection was removed." };
            foreach (Root root in Snapshot())
            {
                try { Unprotect(root); }
                catch (Exception e)
                {
                    if (!IsExpected(e)) throw;
                    reply.Lines.Add(e.Message);
                    reply.Ok = false;
                    reply.Message = "Some protection could not be removed.";
                }
            }
            store.Log(caller.Name, reply.Ok ? "Done" : "Failed", "Remove all protection", "");
            return reply;
        }

        /// <summary>
        /// The way back from a forgotten password. An administrator could take ownership of the files
        /// anyway; this does the same without damaging permissions, and leaves a record.
        /// </summary>
        private Reply Recover(WindowsIdentity caller)
        {
            if (!new WindowsPrincipal(caller).IsInRole(WindowsBuiltInRole.Administrator))
                throw new GuardException("Run this from a command prompt opened with \"Run as administrator\".");
            lock (work)
            {
                Reply reply = UnprotectAll(caller);
                if (!reply.Ok) return reply;
                store.PasswordHash = "";
                store.Save();
                store.Log(caller.Name, "Done", "Reset password", "");
                return new Reply { Ok = true, Message = "All protection was removed. Open FileGuard to set a new password." };
            }
        }

        private Reply SetFirstPassword(string password, WindowsIdentity caller)
        {
            lock (work)
            {
                if (store.PasswordHash != "") throw new GuardException("A password is already set.");
                store.PasswordHash = Password.Hash(password);
                store.Save();
                store.Log(caller.Name, "Done", "Set password", "");
                return new Reply { Ok = true, Message = "The password was set." };
            }
        }

        private Reply Status()
        {
            Reply reply = new Reply { Ok = true };
            reply.Lines.Add("version\t" + Assembly.GetExecutingAssembly().GetName().Version.ToString(3));
            reply.Lines.Add("runtime\t" + Environment.Version);
            reply.Lines.Add("password\t" + (store.PasswordHash == "" ? "0" : "1"));
            reply.Lines.Add("popup\t" + (store.Popup ? "1" : "0"));
            foreach (Root root in Snapshot())
            {
                string state = !Native.Exists(root.Path) ? "Not found"
                    : root.State != RootState.Active ? "Working"
                    : Protector.IsLocked(root.Path) ? "Protected" : "Needs check";
                reply.Lines.Add("root\t" + state + "\t" + root.Path);
            }
            return reply;
        }

        private Root Find(string path)
        {
            lock (store.Roots)
                return store.Roots.Find(delegate (Root r) { return r.State == RootState.Active && Paths.IsWithin(path, r.Path); });
        }

        private List<Root> Snapshot()
        {
            lock (store.Roots) return new List<Root>(store.Roots);
        }

        private List<string> RootPaths()
        {
            return Snapshot().ConvertAll(delegate (Root r) { return r.Path; });
        }

        private void Pin(Root root)
        {
            if (!pins.ContainsKey(root.Id) && Native.Exists(root.Path)) pins[root.Id] = Protector.Pin(root.Path);
        }

        private void Unpin(Root root)
        {
            SafeFileHandle pin;
            if (!pins.TryGetValue(root.Id, out pin)) return;
            pin.Close();
            pins.Remove(root.Id);
        }

        private void RememberTemp(string path)
        {
            store.TempFile = path;
            store.Save();
        }

        /// <summary>Windows records refused deletes only while something is protected.</summary>
        private void UpdateAudit()
        {
            if (store.Roots.Count > 0)
            {
                // Adds to what was noted earlier, so the original Windows setting is never forgotten.
                int changed = AuditPolicy.Enable();
                if (changed == 0) return;
                store.AuditChanged |= changed;
            }
            else if (store.AuditChanged != 0)
            {
                AuditPolicy.Disable(store.AuditChanged);
                store.AuditChanged = 0;
            }
            else return;
            store.Save();
        }

        private static bool IsExpected(Exception e)
        {
            return e is GuardException || e is Win32Exception || e is IOException || e is UnauthorizedAccessException;
        }
    }
}
