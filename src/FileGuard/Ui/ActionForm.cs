using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace FileGuard.Ui
{
    /// <summary>
    /// The password window for protected files. Opens from the right-click menu, after Windows has
    /// blocked a delete, or from the main window. More files can be dragged onto it.
    /// </summary>
    internal sealed class ActionForm : Form
    {
        private readonly ListBox files = new ListBox { Width = 500, Height = 116, HorizontalScrollbar = true, SelectionMode = SelectionMode.MultiExtended, IntegralHeight = false, AccessibleName = "Files", Margin = new Padding(0, 0, 0, 6) };
        private readonly RadioButton delete = Choice("Delete permanently (this does not use the Recycle Bin)");
        private readonly RadioButton move = Choice("Move to another folder...");
        private readonly RadioButton rename = Choice("Rename to:");
        private readonly RadioButton replace = Choice("Replace with an edited copy...");
        private readonly TextBox newName = new TextBox { Width = 360, AccessibleName = "New name", Margin = new Padding(22, 0, 0, 8) };
        private readonly TextBox password = Theme.PasswordBox("Password");

        public ActionForm(IEnumerable<string> paths, bool wasBlocked)
        {
            Text = "FileGuard";
            Font = Theme.Body;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(18);
            AllowDrop = true;

            Button addFiles = Theme.Button("Add files...", false), remove = Theme.Button("Remove from list", false);
            Button ok = Theme.Button("Continue", true), cancel = Theme.Button("Cancel", false);
            addFiles.Click += delegate
            {
                using (OpenFileDialog dialog = new OpenFileDialog { Multiselect = true, Title = "Choose protected files" })
                    if (dialog.ShowDialog(this) == DialogResult.OK) Add(dialog.FileNames);
            };
            remove.Click += delegate
            {
                while (files.SelectedIndices.Count > 0) files.Items.RemoveAt(files.SelectedIndices[0]);
                UpdateChoices();
            };
            ok.Click += delegate { Run(); };
            cancel.Click += delegate { Close(); };
            AcceptButton = ok;
            CancelButton = cancel;

            Controls.Add(Theme.Column(
                Theme.Text(wasBlocked ? "These files are protected" : "Change protected files", Theme.Title, SystemColors.ControlText),
                Theme.Text(wasBlocked ? "Windows blocked the change. Choose what to do and enter the password." : "Choose what to do and enter the password.", Theme.Body, Theme.Muted),
                files, Theme.Row(addFiles, remove), delete, move, rename, newName, replace,
                Theme.Text("Password"), password, Theme.Row(ok, cancel)));

            newName.TextChanged += delegate { if (newName.Focused) rename.Checked = true; };
            DragEnter += delegate (object sender, DragEventArgs e) { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Link; };
            DragDrop += delegate (object sender, DragEventArgs e) { Add((string[])e.Data.GetData(DataFormats.FileDrop)); };
            // A window that Windows opens in the background would otherwise stay behind Explorer.
            Shown += delegate { TopMost = true; Activate(); TopMost = false; password.Focus(); };
            Add(paths);
        }

        private static RadioButton Choice(string text)
        {
            return new RadioButton { Text = text, AutoSize = true, Margin = new Padding(0, 2, 0, 4) };
        }

        private void Add(IEnumerable<string> paths)
        {
            foreach (string path in paths) if (!files.Items.Contains(path)) files.Items.Add(path);
            UpdateChoices();
        }

        private void UpdateChoices()
        {
            bool one = files.Items.Count == 1;
            rename.Enabled = newName.Enabled = one;
            replace.Enabled = one && !Directory.Exists((string)files.Items[0]);
            if (!one) rename.Checked = replace.Checked = false;
            newName.Text = one ? Paths.Name((string)files.Items[0]) : "";
        }

        private void Run()
        {
            Request request = new Request { Password = password.Text };
            foreach (string path in files.Items) request.Paths.Add(path);
            if (request.Paths.Count == 0) { Tell("Add at least one file first."); return; }

            if (delete.Checked) request.Operation = Operation.Delete;
            else if (rename.Checked)
            {
                request.Operation = Operation.Rename;
                request.Argument = newName.Text;
            }
            else if (move.Checked)
            {
                request.Operation = Operation.Move;
                request.Argument = ChooseFolder(this, "Move to which folder?");
            }
            else if (replace.Checked)
            {
                request.Operation = Operation.Replace;
                using (OpenFileDialog dialog = new OpenFileDialog { Title = "Choose the edited copy" })
                    request.Argument = dialog.ShowDialog(this) == DialogResult.OK ? dialog.FileName : null;
            }
            else { Tell("Choose what to do with the files."); return; }
            if (request.Argument == null) return;

            if (delete.Checked && MessageBox.Show(this, "Permanently delete " + Describe(request.Paths) + "?\n\nThis cannot be undone.", "FileGuard",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

            if (Worker.Report(this, Worker.Send(this, request))) Close();
            else
            {
                password.Clear();
                password.Focus();
            }
        }

        private static string Describe(List<string> paths)
        {
            if (paths.Count > 1) return "these " + paths.Count + " items";
            return "\"" + Paths.Name(paths[0]) + "\"" + (Directory.Exists(paths[0]) ? " and everything in it" : "");
        }

        internal static string ChooseFolder(IWin32Window owner, string question)
        {
            using (FolderBrowserDialog dialog = new FolderBrowserDialog { Description = question })
                return dialog.ShowDialog(owner) == DialogResult.OK ? dialog.SelectedPath : null;
        }

        private void Tell(string text)
        {
            MessageBox.Show(this, text, "FileGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
