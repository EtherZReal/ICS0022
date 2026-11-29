## 1. Getting started

The password manager runs in a terminal. Every user has a private vault that only their own master password can open.

**Build and run on Linux**

```
sudo apt install build-essential libssl-dev libcrypt-dev
make
./pm
```

**Run in Docker**

```
docker build -t password-manager .
docker run -it --rm -v pm-data:/data -v pm-backups:/backups password-manager
```

Keep `-it`: without it the program cannot hide what you type at a password prompt. The two volumes hold your data and your backups; keeping them separate means losing one does not lose the other.

Outside Docker, data is kept in the `data` folder (or the folder named in `PM_DATA_DIR`) and backups in `data/backups` (or `PM_BACKUP_DIR`).

## 2. First use

When the program starts it shows the main menu: **1. Register**, **2. Login**, **3. Exit**. Type the number and press Enter.

**Registering.** Choose 1 and enter a username, then a master password twice.

- Username (case-sensitive: Alice and alice are different accounts): 3–32 characters, only letters, digits, `.`, `_` and `-`.
- Master password: 8–72 characters. Use a long passphrase: it protects everything in your vault.
- Each user gets a separate vault that only that user's master password can open.
- **There is no password recovery.** If you forget the master password, the vault cannot be decrypted, by you or anyone else.

**Logging in.** Choose 2 and enter your username and master password. Typed passwords are not shown on screen. After 3 wrong attempts the account is locked for 30 minutes (see section 4).

## 3. The vault menu

After logging in you see your vault menu. Site names must use letters, digits, `.`, `_` or `-` (1–64 characters); usernames and passwords for a site can be 1–99 characters; control characters are not allowed.

| Choice | What it does | Master password asked? |
|---|---|---|
| 1. Add Credential | Saves a username and password for a new site. A site can only be added once; use Update to change it. | No |
| 2. List Credentials | Shows each site and username. Passwords are always shown as `********`. | No |
| 3. Reveal Password | Shows one site's username and password for 10 seconds, then erases them from the screen. Only works when the program runs in a terminal; if the output is redirected to a file or pipe, Reveal is refused. | Yes |
| 4. Update Credential | Replaces the username and password stored for a site. | Yes |
| 5. Delete Credential | Permanently removes a site's entry from your vault. | Yes |
| 6. Logout | Ends the session and clears the key from memory. | No |

## 4. Security behaviour to expect

- **Lockout.** Three wrong master passwords in a row lock the username for 30 minutes. This also applies to the "Re-enter master password" prompts inside the vault; a third wrong entry there logs you out. The same message is shown for unknown usernames, so the program does not reveal which accounts exist.
- **Re-entering the master password.** Reveal, Update and Delete ask for it again, even though you are logged in, so someone at an unattended terminal cannot read or change your passwords.
- **Hidden passwords.** Passwords never appear in lists. A revealed password disappears after 10 seconds. Nothing secret is written to the log or left in a core dump. The log (password\_manager.log) is a plain text file readable only by your account; it lists usernames, site names and event times, so do not share the data folder.
- **Inactivity logout.** If you type nothing for 15 minutes, anywhere in the vault (menu or any prompt), the program logs you out by itself, clears the key from memory and returns to the main menu. Log in again to continue.
- **Interrupting a password prompt.** Ctrl-Z is ignored while you type a password. Ctrl-C ends the program and makes typing visible in the terminal again.
- **Tamper detection.** If a vault file was edited by hand or damaged, the affected entry shows "entry could not be read" instead of wrong data.

## 5. Backups, settings and troubleshooting

**Backups.** Before the users file or a vault file is modified, the existing file is copied to the backup folder as `<file>.<YYYYMMDD-HHMMSS>.bak` (UTC time). The newest 20 copies of each file are kept. Backups hold the same encrypted data as the originals and are just as private (mode 600).

**Restoring.** Close the program, pick the backup you want, and copy it over the damaged file, for example `cp data/backups/vault_alice.txt.20261127-210000.bak data/vault_alice.txt`. There is deliberately no restore command inside the program, because it would be usable before logging in.

**Settings.** `PM_DATA_DIR` (default `data`) sets where users, vaults, the log and lockout state live. `PM_BACKUP_DIR` (default `data/backups`) sets the backup folder. With Docker these are `/data` and `/backups`.

**Troubleshooting.**

- *"Login failed"*: check the username and password; after three failures wait 30 minutes.
- *"Data directory problem"*: the data or backup folder could not be created, a file has that name,   or the folder belongs to another user. Check `PM_DATA_DIR` / `PM_BACKUP_DIR` and who owns the folder. A folder that is merely too open is fixed to mode 700 automatically.
- *Docker shows no menu or exits at once*: run with `-it`.
- *Entries show "could not be read"*: the file was changed outside the program; restore a backup.
- *Deleted something by mistake*: restore the latest backup of your vault file as described above.
