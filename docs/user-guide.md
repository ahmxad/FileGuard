# User guide

## Install

1. Give each person who shares the computer a **standard** account, and keep the administrator
   password to yourself (Control Panel > User Accounts).
2. Download the setup file from the [releases page](https://github.com/ahmxad/FileGuard/releases)
   and run it. FileGuard is not digitally signed, so Windows shows "Unknown publisher".
3. FileGuard opens at the end. **Set the password right away:** until one is set, anyone who uses
   the computer can choose it.

## Protect a folder

Open FileGuard, go to **Protected folders** and choose **Protect folder**. From then on, everyone
can open, play and copy the files, and nobody can delete, rename, move or change them without the
password. This works in every program.

- Everyone with an account on the computer can open files in a protected folder. Do not use it for
  private files.
- Windows, program and whole user account folders cannot be protected. Folders inside a user
  account, such as Documents, can.
- Programs cannot save into a protected folder. Protect finished videos and photos, not a folder you
  work in every day.
- An external hard disk with a protected folder cannot be safely removed while the computer is
  running, because FileGuard keeps the folder open.

## Delete, rename or move a protected file

Either of these opens the FileGuard window:

- Press Delete as usual. Windows says that you need permission. Close that message and use the
  FileGuard window that opens.
- Right-click the file or folder and choose **FileGuard...**

Choose what to do, enter the password and press **Continue**. For several files, drag them onto the
window.

Deleted files do **not** go to the Recycle Bin. Files that are open in a program are skipped and
listed; close the program and try again.

## Edit a protected file

Copy it to another folder, edit the copy, then right-click the protected file, choose
**FileGuard... > Replace with an edited copy** and pick your copy.

## Add files

In **Protected folders**, select the folder and choose **Add files**. The originals stay where they
are.

## Forgotten password

There is no way to look it up. An administrator can remove all protection and start again. Your
files are not touched.

1. Click Start, type `cmd`, right-click **cmd.exe** and choose **Run as administrator**.
2. Run `"C:\Program Files\FileGuard\FileGuard.exe" --recover`
3. Open FileGuard, set a new password and protect the folders again.

## Uninstall

Use Control Panel > Programs and Features. You need an administrator account and the FileGuard
password. All files get their original permissions back.

If you plan to reinstall Windows, uninstall FileGuard first.

## Problems

| What you see | What to do |
|---|---|
| "The FileGuard service is not running" | Files are still protected. Restart the computer. |
| A folder shows "Needs check" | Choose **Check and repair**. |
| A folder shows "Not found" | Connect its drive. If the folder is really gone, select it and choose **Unprotect**. |
| No window after pressing Delete | Right-click the file and choose **FileGuard...** |
