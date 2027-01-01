# Windows 7 checklist

CI runs on Windows Server 2022, so this list covers what only a real Windows 7 SP1 computer can show.
Use **copies** of files, never the only copy. Do the steps in order.

Windows edition: ________  RAM: ________  FileGuard version: ________  Date: ________

## Install

- [ ] Setup runs and FileGuard opens without asking for a .NET download.
- [ ] Set a password. Protect a test folder that has a video, a photo and a subfolder.

## As a standard user

- [ ] The video plays, the photo opens, and a file and a folder can be copied to a USB stick.
- [ ] Delete, Shift+Delete, rename, and cut and paste are all refused in Explorer.
- [ ] Browsing, right-clicking and viewing properties do **not** open the FileGuard window.
- [ ] Pressing Delete opens the FileGuard window after the Windows message.
- [ ] Saving over the photo from Paint is refused.
- [ ] `del`, `ren` and `move` are refused in a command prompt.
- [ ] A wrong password is refused. The right one deletes only the chosen file.
- [ ] Rename, move to USB, replace and add files work with the password.
- [ ] The activity log shows both the blocked and the approved operations.

## As an administrator

- [ ] Pressing Delete and then **Continue** in the Windows message still does not delete the file.

## Restart and failure

- [ ] After a restart, log in at once and try to delete a file. It is refused.
- [ ] End `FileGuard.exe` (the one run by SYSTEM) in Task Manager. Files stay protected, and the
      service is back within about 5 seconds.
- [ ] Hold the power button during a large move to another drive. After restarting, the original is
      complete.

## Resources

- [ ] In Task Manager, the service uses less than 30 MB of memory and no CPU when idle.
- [ ] Starting Windows is not noticeably slower.

## Uninstall

- [ ] Uninstalling asks for the password, and stops if it is wrong.
- [ ] Afterwards, the standard user can delete and rename the files normally.
