using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace FileGuard.Ui
{
    internal sealed class MainForm : Form
    {
        internal static readonly string[] Sections = { "Dashboard", "Protected folders", "Password", "Settings", "Activity log", "About" };

        private readonly Panel content = new Panel { Dock = DockStyle.Fill, Padding = new Padding(28, 22, 28, 22), AutoScroll = true, BackColor = SystemColors.Window };
        private readonly List<Button> tabs = new List<Button>();
        private readonly Func<Request, Reply> ask;
        private int section;

        private Status status;

        /// <summary>What the service reports, in a usable form.</summary>
        private sealed class Status
        {
            public bool Running, HasPassword, Popup;
            public string Message = "", Version = "";
            public readonly List<string[]> Roots = new List<string[]>();
        }

        /// <param name="ask">Sends requests that need no password. Tests pass their own.</param>
        public MainForm(Func<Request, Reply> ask)
        {
            this.ask = ask;
            Text = "FileGuard";
            Font = Theme.Body;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(820, 540);
            MinimumSize = new Size(760, 480);

            Panel side = new Panel { Dock = DockStyle.Left, Width = 190, BackColor = Theme.Side };
            for (int i = 0; i < Sections.Length; i++)
            {
                int index = i;
                Button tab = new Button
                {
                    Text = Sections[i], Bounds = new Rectangle(0, 70 + i * 42, 190, 42), FlatStyle = FlatStyle.Flat, TextAlign = ContentAlignment.MiddleLeft,
                    Padding = new Padding(18, 0, 0, 0), ForeColor = Color.White, BackColor = Theme.Side, Font = Theme.Body, TabIndex = i
                };
                tab.FlatAppearance.BorderSize = 0;
                tab.FlatAppearance.MouseOverBackColor = Theme.SideSelected;
                tab.Click += delegate { ShowSection(index); };
                tabs.Add(tab);
                side.Controls.Add(tab);
            }
            side.Controls.Add(new Label { Text = "FileGuard", Font = Theme.Title, ForeColor = Color.White, Location = new Point(14, 18), AutoSize = true });

            Controls.Add(content);
            Controls.Add(side);
            Load += delegate { ShowSection(0); };
        }

        internal void ShowSection(int index)
        {
            section = index;
            status = ReadStatus();
            for (int i = 0; i < tabs.Count; i++)
            {
                tabs[i].BackColor = i == index ? Theme.SideSelected : Theme.Side;
                tabs[i].Font = i == index ? Theme.Strong : Theme.Body;
            }

            Control page;
            switch (index)
            {
                case 0: page = Dashboard(); break;
                case 1: page = Folders(); break;
                case 2: page = PasswordPage(); break;
                case 3: page = Settings(); break;
                case 4: page = ActivityLog(); break;
                default: page = About(); break;
            }
            content.SuspendLayout();
            while (content.Controls.Count > 0) content.Controls[0].Dispose();
            if (page.Dock == DockStyle.None) page.Location = new Point(content.Padding.Left, content.Padding.Top);
            content.Controls.Add(page);
            content.ResumeLayout();
        }

        private Status ReadStatus()
        {
            Reply reply = ask(new Request { Operation = Operation.Status });
            Status result = new Status { Running = reply.Ok, Message = reply.Message };
            foreach (string line in reply.Lines)
            {
                string[] parts = line.Split('\t');
                switch (parts[0])
                {
                    case "version": result.Version = parts[1]; break;
                    case "password": result.HasPassword = parts[1] == "1"; break;
                    case "popup": result.Popup = parts[1] == "1"; break;
                    case "root": result.Roots.Add(new[] { parts[2], parts[1] }); break;
                }
            }
            return result;
        }

        private static Label Heading(string text)
        {
            return Theme.Text(text, Theme.Title, SystemColors.ControlText);
        }

        private Control Dashboard()
        {
            int problems = status.Roots.FindAll(delegate (string[] root) { return root[1] != "Protected"; }).Count;
            string state, detail;
            Color colour = Theme.Bad;
            Button next;
            if (!status.Running)
            {
                state = "Service not running";
                detail = status.Message;
                next = Theme.Button("Try again", true);
                next.Click += delegate { ShowSection(0); };
            }
            else if (!status.HasPassword)
            {
                state = "Set a password to begin";
                detail = "You will need it to delete, move or change protected files.";
                next = Theme.Button("Set password", true);
                next.Click += delegate { ShowSection(2); };
            }
            else if (status.Roots.Count == 0)
            {
                state = "Nothing is protected yet";
                detail = "Add the folders you want to keep safe.";
                next = Theme.Button("Add a folder", true);
                next.Click += delegate { ShowSection(1); };
            }
            else if (problems > 0)
            {
                state = "Needs attention";
                detail = problems + " protected " + (problems == 1 ? "item needs" : "items need") + " a check.";
                next = Theme.Button("Show", true);
                next.Click += delegate { ShowSection(1); };
            }
            else
            {
                state = "Protected";
                detail = status.Roots.Count + (status.Roots.Count == 1 ? " item is" : " items are") + " protected. Everyone can open and copy the files. Changing them needs the password.";
                colour = Theme.Good;
                next = Theme.Button("Change protected files...", true);
                next.Click += delegate { using (ActionForm form = new ActionForm(new string[0], false)) form.ShowDialog(this); ShowSection(section); };
            }
            return Theme.Column(Heading("Dashboard"), Theme.Text(state, new Font("Segoe UI Semibold", 15f), colour), Theme.Text(detail), next);
        }

        private Control Folders()
        {
            ListView list = Table(new[] { "Folder or file", "State" }, new[] { 420, 110 });
            list.MultiSelect = false;
            foreach (string[] root in status.Roots) list.Items.Add(new ListViewItem(root));

            Button addFolder = Theme.Button("Protect a folder...", true), addFile = Theme.Button("Protect a file...", false);
            Button copyIn = Theme.Button("Add files to it...", false), remove = Theme.Button("Remove protection...", false), check = Theme.Button("Check and repair", false);
            addFolder.Enabled = addFile.Enabled = status.HasPassword;
            check.Enabled = status.Roots.Count > 0;
            copyIn.Enabled = remove.Enabled = false;
            list.SelectedIndexChanged += delegate { copyIn.Enabled = remove.Enabled = list.SelectedItems.Count == 1; };

            addFolder.Click += delegate { Protect(ActionForm.ChooseFolder(this, "Which folder do you want to protect?")); };
            addFile.Click += delegate
            {
                using (OpenFileDialog dialog = new OpenFileDialog { Title = "Which file do you want to protect?" })
                    if (dialog.ShowDialog(this) == DialogResult.OK) Protect(dialog.FileName);
            };
            copyIn.Click += delegate
            {
                string folder = list.SelectedItems[0].Text;
                using (OpenFileDialog dialog = new OpenFileDialog { Multiselect = true, Title = "Choose files to copy into " + folder })
                    if (dialog.ShowDialog(this) == DialogResult.OK) Send(Operation.Add, "Copy files into " + folder + ".", folder, dialog.FileNames);
            };
            remove.Click += delegate
            {
                string path = list.SelectedItems[0].Text;
                Send(Operation.Unprotect, "Remove protection from " + path + ".\nAnyone will be able to change or delete it.", "", path);
            };
            check.Click += delegate { Send(Operation.Check, "Check every protected file and repair its protection. This can take a while.", ""); };

            Control top = Theme.Column(Heading("Protected folders"), Theme.Text("Files in these folders can be opened and copied by everyone who uses this computer."));
            Control bottom = Theme.Row(addFolder, addFile, copyIn, remove, check);
            return Fill(top, list, bottom);
        }

        private void Protect(string path)
        {
            if (path != null) Send(Operation.Protect, "Protect " + path + ".\nEveryone who uses this computer will be able to open these files.", "", path);
        }

        private Control PasswordPage()
        {
            TextBox current = Theme.PasswordBox("Current password"), first = Theme.PasswordBox("New password"), second = Theme.PasswordBox("New password again");
            Button save = Theme.Button(status.HasPassword ? "Change password" : "Set password", true);
            save.Enabled = status.Running;
            save.Click += delegate
            {
                if (first.Text != second.Text)
                {
                    MessageBox.Show(this, "The two new passwords are not the same.", "FileGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Request request = new Request { Operation = status.HasPassword ? Operation.ChangePassword : Operation.SetPassword, Password = current.Text, Argument = first.Text };
                Reply reply = Worker.Send(this, request);
                if (!Worker.Report(this, reply)) return;
                MessageBox.Show(this, reply.Message, "FileGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                ShowSection(0);
            };
            AcceptButton = save;

            List<Control> controls = new List<Control> { Heading("Password"), Theme.Text("Use at least " + Password.MinLength + " characters. Write it down somewhere safe: it cannot be looked up later.") };
            if (status.HasPassword) controls.AddRange(new Control[] { Theme.Text("Current password"), current });
            controls.AddRange(new Control[] { Theme.Text("New password"), first, Theme.Text("New password again"), second, save });
            return Theme.Column(controls.ToArray());
        }

        private Control Settings()
        {
            CheckBox popup = new CheckBox { Text = "Ask for the password after Windows blocks a delete, rename or move", Checked = status.Popup, AutoSize = true, Enabled = status.HasPassword, Margin = new Padding(0, 6, 0, 6) };
            popup.Click += delegate { Send(Operation.SetPopup, popup.Checked ? "Turn the password window on." : "Turn the password window off.", popup.Checked ? "1" : "0"); };
            return Theme.Column(Heading("Settings"), popup,
                Theme.Text("Windows shows its own message first. Files stay protected whether this is on or off.\nYou can always right-click a file and choose FileGuard.", Theme.Body, Theme.Muted));
        }

        private Control ActivityLog()
        {
            ListView list = Table(new[] { "Time", "User", "Result", "Action", "Item" }, new[] { 125, 120, 75, 110, 400 });
            list.ShowItemToolTips = true;
            foreach (string line in ask(new Request { Operation = Operation.ReadLog }).Lines)
            {
                string[] parts = line.Split('\t');
                if (parts.Length < 5) continue;
                ListViewItem item = new ListViewItem(parts) { ToolTipText = parts[4] };
                if (parts[2] != "Done") item.ForeColor = Theme.Bad;
                list.Items.Add(item);
            }
            return Fill(Theme.Column(Heading("Activity log"), Theme.Text("Approved and blocked operations, newest first.")), list, null);
        }

        private Control About()
        {
            return Theme.Column(Heading("About"),
                Theme.Text("FileGuard " + typeof(MainForm).Assembly.GetName().Version.ToString(3), Theme.Strong, SystemColors.ControlText),
                Theme.Text("Free software under the MIT License. Works without an internet connection."),
                Theme.Text("Made for Windows 7 SP1, 64-bit. This computer: " + Environment.OSVersion.VersionString + "."),
                Theme.Text("What FileGuard cannot do", Theme.Strong, SystemColors.ControlText),
                Theme.Text("Windows administrators can remove the protection. So can anyone who starts the computer from another system or takes out the disk. Keep a second copy of files you cannot replace."));
        }

        private void Send(Operation operation, string description, string argument, params string[] paths)
        {
            string password = PasswordDialog.Ask(this, description);
            if (password != null) Worker.Report(this, Worker.Send(this, new Request { Operation = operation, Password = password, Argument = argument, Paths = new List<string>(paths) }));
            ShowSection(section);
        }

        private static ListView Table(string[] columns, int[] widths)
        {
            ListView list = new ListView { View = View.Details, FullRowSelect = true, HideSelection = false, Dock = DockStyle.Fill, Font = Theme.Body };
            for (int i = 0; i < columns.Length; i++) list.Columns.Add(columns[i], widths[i]);
            return list;
        }

        private static Control Fill(Control top, Control middle, Control bottom)
        {
            TableLayoutPanel table = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            table.Controls.Add(top, 0, 0);
            table.Controls.Add(middle, 0, 1);
            if (bottom != null)
            {
                bottom.Dock = DockStyle.Fill;
                table.Controls.Add(bottom, 0, 2);
            }
            return table;
        }
    }
}
