# Declaration of AI use
I used generative AI tools in this project: Claude (Anthropic), Copilot (Microsoft) and GitHub Copilot. I am stating this openly so that the use is transparent.

- Claude was used throughout the project: to discuss and choose the design (bcrypt for verification, PBKDF2 and AES-256-GCM for the vault, per-user vault files, rate limiting, re-authentication), to write and revise code, to help write the unit and end-to-end tests, to help fix bugs found through testing and peer code review, and to draft this report and the user manual.
- GitHub Copilot was used in VS Code as an editor assistant while writing and editing code, for suggestions and completion.
- Microsoft Copilot was used occasionally as a quick reference for setup and tooling questions unrelated to the program's logic, such as installing libraries, configuring the environment, and terminal or Git commands.

I ran, tested and reviewed the program and the tests myself, plus had a peer code review the programm when near completion, and I take responsibility for the submitted work, including any mistakes in it. The AI tools did not replace my own testing or understanding of the result, and I can explain how the program works.

## 1. Introduction

This project is a command-line password manager written in C. Several users can register, and each keeps a personal vault of credentials (site, username, password) that is encrypted on disk and can only be opened with that user's master password.

**Objectives.** The aim is to apply the secure programming principles from the course in one working program:

- store credentials with strong encryption, and let users add, list, reveal, update and delete them;
- protect the master password with a slow hash and never store it;
- wipe secrets from memory after use;
- validate every input, so malformed or malicious input cannot cause damage;
- keep each user's data separate and log key events without ever logging a secret.

**Relevance.** A password manager is a small system where every course topic matters: cryptography, memory safety in C, input validation, access control and error handling. A single mistake, such as a missing bounds check or a password left in memory, directly undermines the program's purpose.

**Scope.** The program protects data at rest and limits what a person at an unattended terminal can do. It does not defend against an attacker with root access, malware or keyloggers on the same machine, and a forgotten master password cannot be recovered.

## 2. Implementation

The program is split into small C modules: `main.c` (menu and process hardening), `auth.c` (registration, login), `vault.c` (credential operations), `crypto.c` (hashing, key derivation, encryption), `lockout.c` (rate limiting), `backup.c` and `paths.c` (files and backups), `logging.c` and `utils.c` (logging, input, wiping). It builds with `make` and also runs in a Docker container as an unprivileged user.

### 2.1 Master password and encryption

Two separate secrets come from the master password, so a stolen users file never helps to decrypt a vault.

- **Verification:** bcrypt, cost 12, random salt per user. Passwords are limited to 72 bytes because bcrypt ignores the rest; longer ones are rejected, not truncated.
- **Vault key:** PBKDF2-HMAC-SHA256, 600,000 iterations, with a second random per-user salt. The 32-byte key lives only in memory during a session.
- **Encryption:** AES-256-GCM (OpenSSL) with a fresh random 12-byte IV for every field. The stored value is hex of IV, tag and ciphertext. The owner, site and field name are authenticated with each value, so moving or editing an entry makes decryption fail instead of showing wrong data.

### 2.2 Storage and access control

Each user has their own file, `vault_<name>.txt`, with one line per credential: the site in readable form, and the username and password encrypted. The owner always comes from the logged-in session, never from typed input, so a user can only open their own file. Files are created with mode 600, directories 700; an existing data or backup folder must belong to the user and is tightened to 700 if it is more open. Changes are written to a temporary file and moved into place in one step, so a crash cannot leave a half-written vault.

### 2.3 Authentication, rate limiting and re-authentication

Three wrong master passwords lock a username for 30 minutes. Unknown usernames are counted the same way and get a dummy bcrypt run, so the program does not reveal which accounts exist. The lock is checked again after the password has been typed, so a login prompt that was already open when the account was locked cannot get in. Revealing, updating or deleting a credential asks for the master password again and uses the same failure counter; the third wrong answer ends the session. A session also ends by itself after 15 minutes without input: every wait for input has a deadline (poll), so the program logs out and wipes the key even if the user is away at a prompt.

### 2.4 Secure memory handling

Passwords and decrypted fields are held in fixed-size buffers and wiped with a volatile loop (secure_zero) or OpenSSL's cleanse immediately after use. The vault key is locked in memory (mlock) and wiped at logout. The lock is best effort: if the system refuses it (for example a low memory-lock limit in a container), the program carries on, so protection against swap is then not guaranteed. Core dumps are disabled, the process is marked non-dumpable, and stdin is unbuffered so typed passwords are not kept in a second copy. A revealed password is written straight to the terminal from a local buffer that is wiped at once, then erased from the screen after 10 seconds. If the output is not a terminal (redirected to a file or pipe), Reveal is refused, because the password could not be erased from there. If the program is interrupted during a password prompt, the terminal's echo is restored. Failed decryption also zeroes its output buffer.

### 2.5 Input validation

All inputs are checked against allowlists. Account names are case-sensitive and are 3 to 32 and sites 1 to 64 characters from letters, digits, `.`, `_` and `-`. The master password is 8 to 72 bytes; credential usernames and passwords are 1 to 99 bytes. All lengths are counted in bytes, so a password with non-ASCII characters allows fewer characters. Control characters, including escape codes and C1 control codes, and malformed UTF-8 are rejected. Every read is bounded; an over-long line is discarded whole and the buffer wiped.

### 2.6 Logging, errors and backups

Events are logged as `time=... event=... user=... target=...` lines (logins, locks, credential changes, reveals, failed re-authentication, timeouts). Only validated names are logged and never a secret. User-facing messages are generic ("Login failed", "Credential not found"). Before the users file or a vault file changes, a timestamped backup is made (mode 600, newest 20 kept); restoring is a manual file copy.

## 3. Security analysis

### 3.1 Vulnerabilities and mitigations

| Threat | Mitigation |
| --- | --- |
| Stolen users file, offline guessing of the master password | bcrypt cost 12 with a random salt; minimum length 8 |
| Online guessing at login or at a re-prompt | 3 failures lock the username for 30 minutes; the third wrong re-prompt ends the session |
| Finding out which usernames exist | One generic "Login failed"; dummy bcrypt run and identical rate limiting for unknown names |
| Reading the vault file | AES-256-GCM per field, key derived from the master password and never stored |
| Editing, swapping or re-labelling records, or copying a vault under another user's name | Authenticated encryption with owner, site and field bound in; any change makes decryption fail |
| One user reading another's data | Separate vault per user; owner comes only from the session |
| Buffer overflow from long input | Every read is bounded; over-long lines are rejected and discarded |
| Injection, escape codes, log forging | Allowlist validation; only validated names are logged |
| Secrets left in memory, core dumps, swap | Wiping after use, core dumps off, non-dumpable process, key locked in memory |
| Unattended terminal | Master password re-entry for reveal, update and delete; 15-minute inactivity logout |
| Information leaks through errors and logs | Generic messages; logs hold events only, never secrets |
| Crash while writing | Temporary file plus atomic rename; backup before every change |
| Revealed password left in a file or pipe | Reveal is refused when the output is not a terminal |
| Data folder readable by other users | Existing folders are checked at start: must belong to the user, tightened to 700 |

### 3.2 Accepted risks and limitations

- **Deleting or rolling back the data files.** Anyone who can already write to the files can delete them, and a program running as an ordinary user cannot prevent that (a database file would be just as deletable). It is a loss of availability, not a disclosure, and is reduced by automatic backups.
- **Locking out a known user.** Anyone who knows a username can trigger a 30-minute lock. This follows from rate limiting; the alternative is unlimited guessing. Usernames and site names are case-sensitive; on a case-insensitive file system (Windows, macOS) two usernames that differ only in case would share one vault file, so the program is meant for case-sensitive file systems such as Linux and Docker volumes. Registration also reveals whether a username is already taken. The log file is plain text with owner-only permissions: it holds no secrets, but it lists usernames, site names and event times, it is not tamper-proof (anyone with write access can edit or delete entries) and it is never rotated. Encrypting or signing the log and rotating it would be future work.
- **Weak master passwords** are only limited by length (8 to 72). There is no strength check and no password recovery.
- **Parallel login attempts.** The lock is checked before the password is verified and the failure is recorded afterwards, as separate steps. Several instances started at the same moment can therefore each get one guess before the lock appears. The extra guesses are limited by the number of parallel instances, and each one costs a bcrypt run. Closing the gap would mean holding the data lock across check, verify and record, which makes all logins wait for each other. If lockout.txt cannot be written, the failure is not recorded. Anyone who can write to that file can also reset the counters, which is the same class of risk as deleting the data files.
- **Root, memory-reading malware and keyloggers** are out of scope for a user-space program.
- **Locking is best effort.** The data lock (`flock`) covers each read-check-write sequence, but if the lock file cannot be opened the program continues without a lock. Listing and revealing read without the lock; this is safe because vault files are replaced by an atomic rename and a partly appended line is skipped when read. After a rename the containing directory is not synced, so a power failure right after a change can bring back the previous version of a file. The file is never half-written.
- **Reveal Password.** The requirements say passwords must never be shown in cleartext. Listing always masks passwords. Reveal is a deliberate, narrow exception: it needs the master password again, shows one entry for 10 seconds and then erases it from the screen, and is logged. Erasing the line does not clear terminal scrollback, a terminal multiplexer's history or a screen recording. Without it the manager would not be usable for its purpose. It can be removed with no other change if it is not acceptable.

### 3.3 Testing and results

Tests are run with `make test` (and `make test-asan` for AddressSanitizer and UBSan). All pass, including under the sanitizers.

| Suite | What it checks | Result |
| --- | --- | --- |
| Crypto unit tests (38 checks) | bcrypt hash and verify, key derivation, AES-GCM round trip, wrong key or AAD, tampered or malformed data, hex helpers | All passed |
| Memory-handling unit tests | wiping functions, over-long input wipes the buffer and the next line is intact, failed decryption zeroes its output, key wiped | All passed |
| End-to-end: registration, login | Valid and invalid names and passwords, duplicates, bcrypt storage, file permissions | All passed |
| End-to-end: vault | Plaintext never in the vault file or the log, listing masks passwords, reveal needs the master password | All passed |
| End-to-end: access control | Per-user vaults, same site name in two vaults, no cross-user access | All passed |
| End-to-end: input validation | Over-long and malformed names, sites, credentials, menu input, EOF, escape codes in names | All passed |
| End-to-end: tampering | Vault copied under another name, swapped ciphertexts, flipped character, edited users file | All attacks detected or harmless |
| End-to-end: re-authentication | Update and delete refused with a wrong master password, work with the right one | All passed |
| End-to-end: rate limiting | Lock after 3 failures (also for unknown names), expiry, re-prompt lockout ends the session | All passed |
| End-to-end: backups | Backups created with mode 600, restore works, rotation keeps 20, unrelated files untouched | All passed |
| End-to-end: session and hardening | Inactivity logout, activity keeps the session, core dump limit is 0 | All passed |
| End-to-end: concurrency | Several instances adding entries or registering the same name at once | All passed |
| End-to-end: case-sensitive names | `Alice` and `alice` are separate accounts with separate vaults | All passed |
| End-to-end: reveal needs a terminal | Normal build refuses Reveal on a pipe and prints no password | All passed |
| End-to-end: data folder | A too-open folder is tightened to 700; a file in its place is refused | All passed |

The end-to-end suite has 103 checks in total, including a test that starts several instances at once. They are kept apart by a lock file (flock) taken around every write to the data files, so concurrent sessions cannot overwrite each other's changes. Success messages are only shown after the file write has been checked (write, flush, fsync, close), so a full disk or I/O error is reported instead of a false "saved", and a failed write never replaces the old file. Some tests depend on timing (the inactivity logout and concurrent instances). They measure how long a login takes and scale their waits, but on a very slow or heavily loaded machine an occasional check may still fail; running the suite again passes. Testing found and fixed several issues during development, for example the original single vault with an owner column (replaced by per-user files), update and delete not asking for the master password, and a backup clean-up rule that could have matched another user's backup file. A later code review found and fixed more: a login prompt opened before an account was locked could still log in afterwards; a backup taken at every login pushed the useful backups out of the 20 kept; the results of some writes and syncs were not checked; and Ctrl-C at a password prompt left the terminal without echo.

## 4. Conclusion

**Key takeaways.**

- Keeping the stored password hash and the encryption key separate means a stolen users file never helps to decrypt a vault.
- Authenticated encryption (AES-GCM) with the owner, site and field bound in turns file tampering into a detected failure instead of silently wrong data.
- Most of the security work is in small details: bounded reads, wiping buffers on every exit path, validating before use, and keeping secrets out of logs and error messages.
- Automated end-to-end tests made it safe to change the design late, for example moving to per-user vaults and adding re-authentication for delete, because regressions showed up immediately.

**Challenges.** C gives no automatic protection, so every buffer size and every error path had to be checked by hand; the sanitizer build was useful for this. Defending against someone with direct access to the files turned out to be near impossible locally, so the design focuses on detecting changes and on backups. Choosing the password and key derivation settings meant balancing speed against resistance to guessing. Memory handling in C was probably the hardest to get right because C is the type of language where it is all left up to the programmer to manage in code, nothing is done for you.

**Limitations and future work.** Currently, there is no master password recovery mechanism, password strength validation, or option to change the master password after account creation. Vault integrity could also be strengthened by using an HMAC to detect deleted records or the restoration of older vault files. The current file-based storage system could be replaced with a database such as SQLite, which would provide transaction support, improved locking, and better handling of concurrent access. Testing could also be expanded to cover scenarios such as simultaneous login attempts which I did not have time to test out much.