# FileGuard

[![CI](https://github.com/ahmxad/FileGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmxad/FileGuard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Password-protected deletion guard for shared Windows 7 computers.

Everyone can open, play and copy the files in a protected folder. Deleting, renaming, moving,
overwriting or changing them needs a password. Files stay where they are, with their own names
and formats: nothing is hidden or encrypted.

![Protected folders window](docs/images/protected-folders.png)

> **Status: pre-release, not yet verified on Windows 7.** Automated tests run on Windows Server 2022
> with the .NET 3.5 runtime that Windows 7 uses. The
> [Windows 7 checklist](docs/windows-7-checklist.md) is still open. Do not rely on FileGuard for
> files you cannot replace.

## Download

Get the setup file from the [releases page](https://github.com/ahmxad/FileGuard/releases) and follow
the [user guide](docs/user-guide.md).

| | Without the password | With the password |
|---|---|---|
| Open, play, view | Yes | Yes |
| Copy files and folders, also to USB | Yes | Yes |
| Delete, rename, move | No | Yes |
| Overwrite or change contents | No | Yes, by replacing the file with an edited copy |
| Add files to a protected folder | No | Yes |
| Change or remove protection | No | Yes |

## How it works

FileGuard does not try to catch deletions from a background program, because that can be bypassed.
It gives protected files to the Windows SYSTEM account and leaves everyone else read-only access,
so Windows itself refuses the change in every program. A small service carries out the operations
you approve with the password, one request at a time. If the service stops, files stay protected.

When Windows blocks a delete in Explorer, FileGuard opens its password window:

![Password window](docs/images/blocked.png)

See [docs/architecture.md](docs/architecture.md) for the design and the alternatives considered.

## Requirements

- Windows 7 SP1, 64-bit (.NET Framework 3.5 is already part of Windows 7)
- An internal drive formatted as NTFS
- Standard (non-administrator) accounts for the people who share the computer

## Limits

- **Administrators can bypass it**, and so can anyone who starts the computer from another system
  or removes the disk. FileGuard prevents accidents and ordinary misuse, not a determined attacker.
- Pressing Delete in Explorer shows Windows' own "access denied" message first.
- Approved deletes are permanent. They do not go to the Recycle Bin.
- FAT32 and exFAT drives have no file permissions, so they cannot be protected.
- Everyone with an account on the computer can read files in a protected folder.

FileGuard is not a backup. Keep a second copy of anything important.

## Building

Install the [.NET SDK](https://dotnet.microsoft.com/download) 8 or newer, then:

```sh
dotnet build src/FileGuard -c Release
```

This works on Windows and Linux. To build the installer, open `installer/FileGuard.iss` in
[Inno Setup](https://jrsoftware.org/isinfo.php) 6.

The tests (`dotnet test tests/FileGuard.Tests`) need Windows and an administrator prompt. They create
a temporary standard user, install the service and check what that user can do. Run them on a spare
machine or VM.

## License

[MIT](LICENSE)
