# Secure Password Manager (C)

A command-line password manager for a secure programming course in university.
Users can register an account, set a master password and with it, the program creates a separate encrypted vault to store their credentials (site, username, password).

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

Rules: account names are case-sensitive; account name 3-32 and site 1-64 characters from `A-Za-z0-9._-`;
master password 8-72 characters; stored username/password 1-99 characters.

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
- **Credentials:** AES-256-GCM, random IV per field. Owner, site and field are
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
- **Concurrency:** a lock file (`data/.lock`, `flock`) makes writes to the data
  files one at a time, so two instances or two sessions of one user cannot
  overwrite each other's changes.
- **Backups:** a timestamped copy of a data file is made before it changes
  (mode 600, newest 20 kept).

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

- Someone with write access to the data files can delete or roll them back
  (accepted risk; reduced by backups).
- Usernames and site names are case-sensitive. On case-insensitive file systems
  (Windows, macOS) two usernames differing only in case would share a vault
  file; use Linux or a Docker volume.
- Anyone who knows a username can lock it for 30 minutes (follows from rate
  limiting).
- Only the length of the master password is checked; there is no recovery.
- Reveal Password shows a password briefly on screen after re-authentication;
  it is a deliberate exception to "never show passwords".
- Reveal Password only works on a terminal. With output redirected to a file or pipe it is refused, since the password could not be erased from there. 
  (The test build skips this check; T15 checks it on the normal build.)
- The log is stored unencrypted with owner-only permissions. It contains usernames, site names and event times, but no secrets. It is not tamper-proof, and it is not rotated.
- Some end-to-end tests depend on timing (idle timeout, concurrent instances). On a very slow or heavily loaded machine a check may occasionally fail; run make test again then.

## Source layout

    src/     auth, vault, crypto, lockout, backup, paths, logging, utils, main
    tests/   test_crypto.c, test_memory.c, test_app.sh
    Makefile, Dockerfile, .dockerignore, .gitignore

## AI Usage Statement

The following generative AI tools were used during this project:
- Anthropic Claude
- Microsoft Copilot
- GitHub Copilot

These tools were used to assist with:
- Brainstorming and design discussions
- Debugging and troubleshooting
- Reviewing code and identifying potential issues
- Explaining programming and security concepts
- Improving documentation and report writing

All generated content was reviewed by the author before use. Final implementation decisions, testing, and verification were performed by the author, who remains fully responsible for the submitted work.