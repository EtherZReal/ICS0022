# Secure Password Manager (C)

A command-line password manager for a secure programming course in university.
Users can register an account, set a master password and with it, the program creates a separate encrypted vault to store their credentials (site, username, password).

For the design, security analysis and test results, see docs/report.md. For step-by-step usage, see docs/user_manual.md.

## Scope

- Protects stored credentials if the data files are copied or edited.
- Limits what someone at an unattended, logged-in terminal can do.
- Out of scope: root access, malware or keyloggers on the same machine, multi-device sync, and master password recovery (a forgotten master password means the vault cannot be opened).

## Screens and commands

Main menu: `1 Register`, `2 Login`, `3 Exit`.

Vault menu (after login):

| Choice | Action | Master password asked again? |
|---|---|---|
| 1 | Add credential | no |
| 2 | List credentials (passwords always shown as `********`) | no |
| 3 | Reveal password (visible for 10 seconds, then erased) | yes |
| 4 | Update credential | yes |
| 5 | Delete credential | yes |
| 6 | Logout | no |

**Input rules.** All lengths are counted in bytes.
 
| Input | Allowed |
|---|---|
| Account name | 3 to 32 characters from `A-Za-z0-9._-`, case-sensitive |
| Site name | 1 to 64 characters from `A-Za-z0-9._-` |
| Master password | 8 to 72 bytes |
| Credential username and password | 1 to 99 bytes |
 
Control characters and malformed UTF-8 are rejected. A password with non-ASCII characters allows fewer characters than its byte limit.

## Build and run

Needs gcc, make, OpenSSL and libcrypt development files.

    sudo apt install build-essential libssl-dev libcrypt-dev   # Debian/Ubuntu
    make          # builds ./pm
    ./pm          # runs it

Docker (needs `-it`: the program is interactive and hides password input):

    docker build -t password-manager .
    docker run -it --rm -v pm-data:/data -v pm-backups:/backups password-manager

## Tests

    make test         # unit tests + end-to-end tests (about a minute)
    make test-unit    # crypto and memory-handling unit tests only
    make test-asan    # end-to-end tests under AddressSanitizer + UBSan

`make test` runs the crypto unit tests (`tests/test_crypto.c`), the
memory-handling unit tests (`tests/test_memory.c`) and 103 end-to-end checks
(`tests/test_app.sh`) that drive the real program through stdin. The test build
shortens two waits (reveal 1 s, inactivity timeout 3 s); the normal build uses
10 s and 15 minutes.

## Security features

- **Master password:** bcrypt, cost 12; only used to check the password.
- **Vault key:** PBKDF2-HMAC-SHA256, 600,000 iterations, separate per-user
  salt; never stored.
- **Encryption:** AES-256-GCM, random IV per field. Owner, site and field are
  authenticated with each value, so edited, swapped or copied entries fail to
  decrypt.
- **Access control:** one vault file per user (`vault_<name>.txt`); the owner
  comes only from the logged-in session.
- **Rate limiting:** 3 wrong master passwords lock a username for 30 minutes
  (login and re-prompts; unknown names are treated the same way).
- **Re-authentication:** reveal, update and delete ask for the master password.
- **Inactivity logout:** after 15 minutes without input.
- **Memory:** secrets are wiped after use; the key is locked in memory; core
  dumps are disabled; the process is non-dumpable.
- **Input validation:** allowlists, bounded reads, control characters rejected, control characters (including C1 codes) and malformed UTF-8 rejected.
- **Logging:** `time=... event=... user=... target=...` in
  `password_manager.log`; never contains secrets.
- **Concurrency:** A lock file (`data/.lock`, `flock`) makes writes to the data files one at a time. Files are replaced through a temporary file and an atomic rename.
- **Backups:** A timestamped copy is made before a data file changes (mode 600, newest 20 kept)

Files are created with mode 600 and directories with mode 700. An existing data or backup folder must belong to the user; if it is more open than 700, it is tightened.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PM_DATA_DIR` | `data` | users, vaults, log, lockout state |
| `PM_BACKUP_DIR` | `<data dir>/backups` | backups |

Files are created mode 600, directories mode 700. An existing data or backup folder must belong to the user; if it is more open than 700 it is tightened to 700.

## Restoring a backup

Close the program, then copy the backup over the file:

    ls -1 data/backups
    cp data/backups/vault_alice.txt.<timestamp>.bak data/vault_alice.txt
    chmod 600 data/vault_alice.txt

## Known limitations

- **Deleting or rolling back files.** Anyone with write access to the data files can delete them or restore an older copy. Changes to records are detected, but removed records and rollbacks are not. Backups reduce the damage.
- **Parallel login attempts.** The lock is checked, the password verified and the failure recorded as separate steps. Several instances started at the same moment can each get a guess before the lock appears.
- **Best-effort locking.** If the lock file cannot be opened, the program continues without a lock. The directory is not synced after a rename, so a power failure right after a change can bring back the previous version of a file. A file is never left half-written.
- **Best-effort memory lock.** If `mlock` is refused (for example a low memory-lock limit in a container), the program carries on without it, and protection against swap is not guaranteed.
- **Case sensitivity.** Usernames and site names are case-sensitive. On a case-insensitive file system (Windows, macOS) two usernames that differ only in case would share one vault file.
- **Lockout by others.** Anyone who knows a username can lock it for 30 minutes. This follows from rate limiting. Registration also reveals whether a username is taken.
- **Weak master passwords.** Only the length is checked (8 to 72 bytes). There is no strength check and no way to change the master password.
- **Reveal Password.** It shows a password on screen for 10 seconds after re-authentication, a deliberate exception to "never show passwords". It does not clear terminal scrollback, a multiplexer's history or a screen recording. It only works on a terminal: with output redirected to a file or pipe it is refused. The test build skips this check, and test T15 checks it on the normal build.
- **Log file.** It is plain text with owner-only permissions. It holds usernames, site names and event times but no secrets. It is not tamper-proof and is never rotated.
- **Timing-dependent tests.** Some end-to-end tests depend on timing (idle timeout, concurrent instances). On a very slow or heavily loaded machine a check may occasionally fail; run `make test` again.

## Source layout

    src/     auth, vault, crypto, lockout, backup, paths, logging, utils, main
    tests/   test_crypto.c, test_memory.c, test_app.sh
    docs/    report.md, user_manual.md
    Makefile, Dockerfile, .dockerignore, .gitignore

# Declaration of AI use
I used generative AI tools in this project: Claude (Anthropic), Copilot (Microsoft) and GitHub Copilot. I am stating this openly so that the use is transparent.

- Claude was used throughout the project: to discuss and choose the design (bcrypt for verification, PBKDF2 and AES-256-GCM for the vault, per-user vault files, rate limiting, re-authentication), to write and revise code, to help write the unit and end-to-end tests, to help fix bugs found through testing and peer code review, and to draft this report and the user manual.
- GitHub Copilot was used in VS Code as an editor assistant while writing and editing code, for suggestions and completion.
- Microsoft Copilot was used occasionally as a quick reference for setup and tooling questions unrelated to the program's logic, such as installing libraries, configuring the environment, and terminal or Git commands.

I ran, tested and reviewed the program and the tests myself, plus had a peer code review the programm when near completion, and I take responsibility for the submitted work, including any mistakes in it. The AI tools did not replace my own testing or understanding of the result, and I can explain how the program works.