# Architecture

## The problem

A delete, rename or overwrite goes from the program straight to the Windows kernel and NTFS. An
ordinary background program or service is not on that path. It can learn about a change afterwards,
but it cannot stop it. Only two things can: the permission check in NTFS, or a kernel driver.

## Options considered

| Option | Result | Why |
|---|---|---|
| File system watcher | Rejected | Reports a deletion after it has happened. |
| Explorer extension or hook | Rejected | Covers Explorer only. Any other file manager bypasses it. |
| Minifilter driver | Rejected | See below. |
| NTFS permissions and a service | **Chosen** | Enforced by Windows for every program, and stays in force without FileGuard running. |

### Why not a driver

A minifilter is the only way to replace Windows' message with a password box at the moment of
deletion. 64-bit Windows 7 loads signed kernel drivers only, and the signing routes are closed for
a free project:

- Most [cross-certificates expired in 2021](https://learn.microsoft.com/windows-hardware/drivers/install/deprecation-of-software-publisher-certificates-and-commercial-release-certificates),
  so new signatures of that kind are not possible.
- [Attestation signing](https://learn.microsoft.com/windows-hardware/drivers/dashboard/driver-signing-offerings)
  covers Windows 10 and later only, and needs a paid certificate.
- Test-signing mode would turn off driver signature checks for the whole computer.

A fault in a driver can also crash Windows, which is a poor trade for protecting files.

## Protection

For each protected file and folder, FileGuard sets:

- **Owner:** SYSTEM. An owner can always change permissions, so it must not be a household user.
- **Permissions:** full control for SYSTEM; read and execute for Users and Administrators.

Windows allows a delete if the user has delete permission on the item *or* "delete child" permission
on its [parent folder](https://devblogs.microsoft.com/oldnewthing/20070726-00/?p=25833). Inside a
protected folder both are gone. For the protected folder itself, FileGuard adds one rule to the
parent that denies "delete child". Other items in the parent keep their own delete permission.

The original permissions are written to disk before the first change and restored when protection is
removed.

## Authorized operations

The app sends the password, the operation and the exact list of files to the service over a local
named pipe. The service checks the password and performs that one request. There is no unlocked
state, so nothing can be left open by mistake. To edit a file, edit a copy and use Replace.

The service reads and writes files *outside* protected folders as the person who made the request,
so it cannot be used to reach files that person has no access to.

Two more rules keep this honest:

- **The app checks the service.** Before sending a password, it confirms that the other end of the
  pipe is the process Windows started as the FileGuard service.
- **Passwords are slow to guess.** They are stored as PBKDF2-HMAC-SHA512 with a random salt, tuned to
  about half a second on the computer it runs on. After three wrong tries, each further try has to
  wait longer, up to five minutes.

## The password window after a blocked delete

Protected files carry an audit rule for refused deletes, so Windows writes an event to its Security
log. The service reads it, adds a "Blocked" line to the activity log and, if Explorer made the
attempt, starts the password window in that user's session with that user's rights. No extra program
stays in memory. If this part fails, files are just as protected and the right-click entry still works.

Recording refused access needs two Windows audit settings. FileGuard turns them on while something is
protected and turns off only what it turned on.

## Stored data

Settings, saved permissions and the activity log are in `C:\Program Files\FileGuard\Data`, readable
only by SYSTEM. They are not in `ProgramData`, because any user can create folders there and could
prepare a fake one before installation.

## Failure behaviour

| Event | Effect |
|---|---|
| Service stops or crashes | Files stay protected. Authorized operations wait for the service. |
| Restart or power loss | Permissions are on disk, so they apply before anyone logs in. |
| Interrupted protect or unprotect | The service finishes the job at the next start. |
| Interrupted move to another drive | The original is deleted only after the copy was written and compared. |
| Interrupted move out of protection on the same drive | The file is complete, but may still be read-only. Protect and unprotect it to reset it. |

## Limits

- Administrators can take ownership of files. Nothing running under Windows can prevent that.
- Physical access to the disk bypasses all Windows permissions.
- FAT32 and exFAT have no permissions and cannot be protected.
- Files with several names (hard links) are refused, because protecting one name would lock them all.
- The comparison after a copy may read small files from memory, so it does not detect a failing disk.
