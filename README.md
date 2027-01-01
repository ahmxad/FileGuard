# FileGuard

[![CI](https://github.com/ahmxad/FileGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmxad/FileGuard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Password-protected deletion guard for shared Windows 7 computers.

Everyone can open, play and copy the files in a protected folder. Deleting, renaming, moving,
overwriting or changing them needs a password. Files stay where they are, with their own names
and formats: nothing is hidden or encrypted.

> **Status: in development, not yet verified on Windows 7.** Automated tests run on a newer
> Windows version. Do not rely on FileGuard for files you cannot replace.

## How it works

FileGuard does not try to catch deletions from a background program, because that can be bypassed.
It gives protected files to the Windows SYSTEM account and leaves everyone else read-only access,
so Windows itself refuses the change in every program. A small service carries out the operations
you approve with the password, one request at a time.

See [docs/architecture.md](docs/architecture.md) for the design and the alternatives considered.

## Requirements

- Windows 7 SP1, 64-bit (.NET Framework 3.5 is already part of Windows 7)
- An internal drive formatted as NTFS
- Standard (non-administrator) accounts for the people who share the computer

## Limits

- **Administrators can bypass it**, and so can anyone who starts the computer from another system
  or removes the disk. FileGuard prevents accidents and ordinary misuse, not a determined attacker.
- Pressing Delete in Explorer shows Windows' own "access denied" message first.
- FAT32 and exFAT drives have no file permissions, so they cannot be protected.
- Everyone with an account on the computer can read files in a protected folder.

FileGuard is not a backup. Keep a second copy of anything important.

## Building

Install the [.NET SDK](https://dotnet.microsoft.com/download) 8 or newer, then:

```sh
dotnet build src/FileGuard -c Release
```

This works on Windows and Linux. The tests need Windows and an administrator prompt, because they
create a temporary standard user and check what that user can do. Run them on a spare machine or VM.

## License

[MIT](LICENSE)
