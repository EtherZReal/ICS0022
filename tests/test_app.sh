#!/usr/bin/env bash
# End-to-end tests: drive the program through stdin and check what it
# prints and what it leaves on disk. Every test group runs in its own
# throw-away data directory.
#
#   bash tests/test_app.sh [path-to-binary]      (default ./build/pm_test)
#   make test-app

set -u
BIN=${1:-./build/pm_test}
if [ ! -x "$BIN" ]; then
    echo "binary not found: $BIN   (build it with: make test-app)"
    exit 2
fi
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")

REAL_BIN=${2:-}                   # normal build, for checks the test build skips
if [ -n "$REAL_BIN" ]; then
    REAL_BIN=$(cd "$(dirname "$REAL_BIN")" && pwd)/$(basename "$REAL_BIN")
fi

PASS=0
FAIL=0
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

PW='correcthorse'
LONG=$(printf 'a%.0s' $(seq 1 150))

new_env() {                       # fresh data + backup directories
    D="$ROOT/$1"
    rm -rf "$D"
    mkdir -p "$D"
    export PM_DATA_DIR="$D/data" PM_BACKUP_DIR="$D/backups"
}

run() { "$BIN" 2>&1 | sed 's/\x1b\[[0-9;]*[A-Za-z]//g'; }

reg()   { printf '%s\n' 1 "$1" "$2" "$2"; }   # register: user, password
login() { printf '%s\n' 2 "$1" "$2"; }        # login: user, password

f() { printf '%s/%s' "$PM_DATA_DIR" "$1"; }   # path of a data file

ok()  { PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }

has()   { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1   (expected to find: $3)" ;; esac; }
hasnt() { case "$2" in *"$3"*) bad "$1   (should not contain: $3)" ;; *) ok "$1" ;; esac; }
file_has()   { if grep -qF -- "$3" "$2" 2>/dev/null; then ok "$1"; else bad "$1   (not in $2: $3)"; fi; }
file_hasnt() { if grep -qF -- "$3" "$2" 2>/dev/null; then bad "$1   (found in $2: $3)"; else ok "$1"; fi; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1   (got '$2', expected '$3')"; fi; }
count() { printf '%s\n' "$1" | grep -c -F -- "$2"; }

# ---- T1 registration ----
echo "T1 registration and user storage"
new_env t1
out=$({ reg alice "$PW"; reg alice "$PW"
        printf '%s\n' 1 bob short short
        printf '%s\n' 1 'bad name'
        printf '%s\n' 1 carol "$PW" different123
        printf '%s\n' 1 dave "$LONG" "$LONG"
        printf '%s\n' 1 $'bad\033[31mname'
        printf '3\n'; } | run)
has   "T1.1 registration succeeds"                   "$out" "User created successfully"
has   "T1.2 duplicate username rejected"             "$out" "Username already exists"
has   "T1.3 password under 8 characters rejected"    "$out" "Password must be 8-72"
has   "T1.4 username with a space rejected"          "$out" "Username must be 3-32"
has   "T1.5 mismatched confirmation rejected"        "$out" "Passwords do not match"
eq    "T1.6 only the valid account was created"      "$(wc -l < "$(f users.txt)" | tr -d ' ')" "1"
file_has   "T1.7 master password stored as bcrypt"   "$(f users.txt)" '$2b$12$'
file_hasnt "T1.8 master password not stored in clear" "$(f users.txt)" "$PW"
eq    "T1.9 over-long password (150 chars) rejected, no account" "$(grep -c '^dave ' "$(f users.txt)")" "0"
eq    "T1.10 users file is mode 600"                 "$(stat -c %a "$(f users.txt)")" "600"
eq    "T1.11 data directory is mode 700"             "$(stat -c %a "$PM_DATA_DIR")" "700"

# ---- T2 login ----
echo "T2 login"
new_env t2
out=$({ reg alice "$PW"; login alice wrongpassword1; login nobody whatever123
        login alice "$PW"; printf '%s\n' 6 3; } | run)
has   "T2.1 correct password logs in"                "$out" "Login successful!"
eq    "T2.2 wrong password and unknown user both fail with the same message" "$(count "$out" 'Login failed.')" "2"
file_has "T2.3 successful and failed logins are logged" "$(f password_manager.log)" "event=LOGIN_SUCCESS user=alice"
file_has "T2.4 failed login is logged"               "$(f password_manager.log)" "event=LOGIN_FAILED user=alice"

# ---- T3 encrypted vault ----
echo "T3 encrypted vault, listing, reveal"
new_env t3
list=$({ reg alice "$PW"; login alice "$PW"
         printf '%s\n' 1 github alice_gh 'pass 123 !'
         printf '%s\n' 1 mail mailuser77 secretmail9
         printf '%s\n' 2 6 3; } | run)
has   "T3.1 credentials are saved"                   "$list" "Credential saved."
has   "T3.2 listing shows site and username"         "$list" "Site: github | Username: alice_gh | Password: ********"
hasnt "T3.3 listing never prints a password"         "$list" "pass 123"
hasnt "T3.4 listing never prints the other password" "$list" "secretmail9"
file_hasnt "T3.5 vault holds no plaintext password"  "$(f vault_alice.txt)" "pass 123"
file_hasnt "T3.6 vault holds no plaintext password (2)" "$(f vault_alice.txt)" "secretmail9"
file_hasnt "T3.7 vault holds no plaintext username"  "$(f vault_alice.txt)" "alice_gh"
file_hasnt "T3.8 vault holds no plaintext username (2)" "$(f vault_alice.txt)" "mailuser77"
eq    "T3.9 vault file is mode 600"                  "$(stat -c %a "$(f vault_alice.txt)")" "600"
rev=$({ login alice "$PW"
        printf '%s\n' 3 github wrongmaster1
        printf '%s\n' 3 github "$PW"
        printf '%s\n' 6 3; } | run)
has   "T3.10 wrong master password refuses reveal"   "$rev" "Authentication failed."
has   "T3.11 correct master password reveals password" "$rev" "Password: pass 123 !"
has   "T3.12 reveal also shows the username"         "$rev" "Username: alice_gh"
log=$(f password_manager.log)
file_hasnt "T3.13 log never contains a password"     "$log" "pass 123"
file_hasnt "T3.14 log never contains the master password" "$log" "$PW"
file_hasnt "T3.15 log never contains a password hash" "$log" '$2b$'
file_has   "T3.16 reveal is logged"                  "$log" "event=REVEAL_CREDENTIAL user=alice target=github"
file_has   "T3.17 failed re-authentication is logged" "$log" "event=REAUTH_FAILED user=alice"

# ---- T4 access control ----
echo "T4 per-user access control"
new_env t4
out=$({ reg alice "$PW"; reg bob bobspassword1
        login alice "$PW"; printf '%s\n' 1 github alice_gh alicepass1; printf '%s\n' 6
        login bob bobspassword1
        printf '%s\n' 2
        printf '%s\n' 3 github
        printf '%s\n' 4 github
        printf '%s\n' 5 github
        printf '%s\n' 6
        login alice "$PW"; printf '%s\n' 2 6 3; } | run)
has   "T4.1 bob's own list is empty"                 "$out" "(none)"
eq    "T4.2 bob cannot reveal, update or delete alice's entry" "$(count "$out" 'Credential not found.')" "3"
has   "T4.3 alice's entry survives bob's attempts"   "$out" "Site: github | Username: alice_gh"
out=$({ login bob bobspassword1; printf '%s\n' 1 github bob_gh bobpass12; printf '%s\n' 3 github bobspassword1; printf '%s\n' 6 3; } | run)
has   "T4.4 bob can use the same site name in his own vault" "$out" "Credential saved."
has   "T4.5 bob sees his own password, not alice's"   "$out" "Password: bobpass12"
if [ -f "$(f vault_alice.txt)" ] && [ -f "$(f vault_bob.txt)" ]; then ok "T4.6 each user has a separate vault file"; else bad "T4.6 separate vault files missing"; fi
eq    "T4.7 vault_bob.txt is mode 600"               "$(stat -c %a "$(f vault_bob.txt)")" "600"
file_hasnt "T4.8 alice's vault holds nothing of bob's" "$(f vault_alice.txt)" "bob_gh"

# ---- T5 input validation ----
echo "T5 input validation"
new_env t5
out=$({ reg alice "$PW"; login alice "$PW"
        printf '%s\n' 1 'bad site'
        printf '%s\n' 1 "$LONG"
        printf '%s\n' 1 github "$LONG"
        printf '%s\n' 1 github user1 "$LONG"
        printf '%s\n' 1 github user1 pass1
        printf '%s\n' 1 github user2 pass2
        printf '%s\n' abc 99999 0 ''
        printf '%s\n' 6 3; } | run)
eq    "T5.1 invalid site names rejected (space, 150 chars)" "$(count "$out" 'Invalid site name')" "2"
has   "T5.2 over-long credential username rejected"   "$out" "Invalid username"
has   "T5.3 over-long credential password rejected"   "$out" "Invalid password"
has   "T5.4 duplicate site rejected"                  "$out" "already has a credential"
eq    "T5.5 non-numeric / out-of-range menu input is handled" "$(count "$out" 'Invalid option.')" "4"
eq    "T5.6 only one entry was stored"               "$(wc -l < "$(f vault_alice.txt)" | tr -d ' ')" "1"
eof=$(printf '' | run)
has   "T5.7 end of input exits cleanly"              "$eof" "Goodbye."
esc=$({ reg alice "$PW"; login $'ali\033[31mce' "$PW"; printf '3\n'; } | run)
file_hasnt "T5.8 escape codes in a username never reach the log" "$(f password_manager.log)" $'\033'

# ---- T6 tampering with the data files (owner manipulation) ----
echo "T6 tampering with stored files"
setup_t6() {
    new_env "$1"
    { reg alice "$PW"; reg bob bobspassword1
      login alice "$PW"
      printf '%s\n' 1 github alice_gh alicepass1
      printf '%s\n' 1 mail alice_ml alicepass2
      printf '%s\n' 6 3; } | run > /dev/null
}

setup_t6 t6a                      # alice's vault file copied under bob's name
cp "$(f vault_alice.txt)" "$(f vault_bob.txt)"
out=$({ login bob bobspassword1; printf '%s\n' 2; printf '%s\n' 3 github bobspassword1; printf '%s\n' 6 3; } | run)
has   "T6.1 alice's vault copied to bob is unreadable for bob" "$out" "Site: github | (entry could not be read)"
has   "T6.2 reveal of the copied record is refused"           "$out" "Could not read credential."
hasnt "T6.3 alice's data never shown to bob"                 "$out" "alice_gh"

setup_t6 t6b                      # swap the encrypted passwords of two entries
awk 'NR==FNR { if (FNR==1) a=$3; if (FNR==2) b=$3; next } { if (FNR==1) $3=b; else if (FNR==2) $3=a; print }' \
    "$(f vault_alice.txt)" "$(f vault_alice.txt)" > "$D/swap.tmp" && mv "$D/swap.tmp" "$(f vault_alice.txt)"
out=$({ login alice "$PW"; printf '%s\n' 3 github "$PW"; printf '%s\n' 6 3; } | run)
has   "T6.4 swapped ciphertexts are detected"                "$out" "Could not read credential."
hasnt "T6.5 swapped password is not shown"                   "$out" "alicepass2"

setup_t6 t6c                      # flip one character of a ciphertext
awk 'NR==1 { c = substr($2, length($2), 1); r = (c == "0") ? "1" : "0"; $2 = substr($2, 1, length($2)-1) r } { print }' \
    "$(f vault_alice.txt)" > "$D/flip.tmp" && mv "$D/flip.tmp" "$(f vault_alice.txt)"
out=$({ login alice "$PW"; printf '%s\n' 2; printf '%s\n' 6 3; } | run)
has   "T6.6 a single flipped character is detected"          "$out" "(entry could not be read)"

setup_t6 t6d                      # give alice bob's password hash
bobhash=$(awk '$1=="bob"{print $2}' "$(f users.txt)")
awk -v h="$bobhash" '$1=="alice"{$2=h} {print}' "$(f users.txt)" > "$D/u.tmp" && mv "$D/u.tmp" "$(f users.txt)"
out=$({ login alice bobspassword1; printf '%s\n' 2; printf '%s\n' 3 github bobspassword1; printf '%s\n' 6 3; } | run)
has   "T6.7 editing the user file lets someone log in..."    "$out" "Login successful!"
has   "T6.8 ...but the vault stays unreadable (key comes from the real password)" "$out" "(entry could not be read)"
hasnt "T6.9 ...and no stored data is disclosed"              "$out" "alicepass1"

# ---- T7 update needs the master password ----
echo "T7 update requires re-authentication"
new_env t7
{ reg alice "$PW"; login alice "$PW"; printf '%s\n' 1 github alice_gh oldpass123; printf '%s\n' 6 3; } | run > /dev/null
before=$(cksum < "$(f vault_alice.txt)")
out=$({ login alice "$PW"; printf '%s\n' 4 github wrongmaster1; printf '%s\n' 6 3; } | run)
has   "T7.1 update with a wrong master password is refused" "$out" "Authentication failed."
eq    "T7.2 vault unchanged after the refused update"       "$(cksum < "$(f vault_alice.txt)")" "$before"
out=$({ login alice "$PW"; printf '%s\n' 4 github "$PW" new_user newPass456
        printf '%s\n' 3 github "$PW"; printf '%s\n' 6 3; } | run)
has   "T7.3 update with the right master password works"    "$out" "Credential updated."
has   "T7.4 new password is stored"                         "$out" "Password: newPass456"
file_hasnt "T7.5 new password is not in the vault in clear" "$(f vault_alice.txt)" "newPass456"

out=$({ login alice "$PW"; printf '%s\n' 5 github wrongmaster1; printf '%s\n' 2 6 3; } | run)
has   "T7.6 delete with a wrong master password is refused" "$out" "Authentication failed."
has   "T7.7 entry still there after the refused delete"      "$out" "Site: github"
out=$({ login alice "$PW"; printf '%s\n' 5 github "$PW"; printf '%s\n' 2 6 3; } | run)
has   "T7.8 delete with the right master password works"    "$out" "Credential deleted."
hasnt "T7.9 deleted entry no longer listed"                 "$out" "Site: github"

# ---- T8 rate limiting at login ----
echo "T8 login rate limiting"
new_env t8
out=$({ reg alice "$PW"
        login alice wrong1111; login alice wrong2222; login alice wrong3333
        printf '%s\n' 2 alice
        login ghost wrong1111; login ghost wrong2222; login ghost wrong3333
        printf '%s\n' 2 ghost
        printf '3\n'; } | run)
eq    "T8.1 account is locked after 3 failures (correct password not even asked)" "$(count "$out" 'Too many failed attempts.')" "2"
has   "T8.2 lock message names the wait"                    "$out" "Try again in 30 minutes."
file_has   "T8.3 lock is logged"                            "$(f password_manager.log)" "event=ACCOUNT_LOCKED user=alice"
file_has   "T8.4 blocked attempt is logged"                 "$(f password_manager.log)" "event=LOGIN_BLOCKED user=alice"
file_hasnt "T8.5 lockout file holds no password"            "$(f lockout.txt)" "wrong"
# pretend the 30 minutes have passed
awk '{ $3 = 1; $4 = 1; print }' "$(f lockout.txt)" > "$D/l.tmp" && mv "$D/l.tmp" "$(f lockout.txt)"
out=$({ login alice "$PW"; printf '%s\n' 6 3; } | run)
has   "T8.6 lock expires and login works again"             "$out" "Login successful!"
file_hasnt "T8.7 success clears the failure record"         "$(f lockout.txt)" "alice "

# ---- T9 rate limiting at the re-prompt ----
echo "T9 re-authentication prompts are rate limited"
new_env t9
out=$({ reg alice "$PW"; login alice "$PW"
        printf '%s\n' 1 github alice_gh alicepass1
        printf '%s\n' 3 github wrong1111
        printf '%s\n' 3 github wrong2222
        printf '%s\n' 3 github wrong3333
        printf '%s\n' 2 alice
        printf '3\n'; } | run)
has   "T9.1 third wrong master password ends the session" "$out" "Too many failed attempts. Logging out."
has   "T9.2 the account is then locked at login"           "$out" "Try again in 30 minutes."

# ---- T10 backups ----
echo "T10 backups"
new_env t10
{ reg alice "$PW"; reg bob bobspassword1
  login alice "$PW"
  printf '%s\n' 1 github alice_gh alicepass1
  printf '%s\n' 1 mail alice_ml alicepass2
  printf '%s\n' 6 3; } | run > /dev/null
sleep 1.2
out=$({ login alice "$PW"; printf '%s\n' 5 github "$PW"; printf '%s\n' 2 6 3; } | run)
has   "T10.1 credential deleted"                         "$out" "Credential deleted."
hasnt "T10.2 deleted entry no longer listed"             "$out" "Site: github"
n=$(ls "$PM_BACKUP_DIR" | grep -c '^vault_alice\.txt\.[0-9]\{8\}-[0-9]\{6\}\.bak$')
if [ "$n" -ge 1 ]; then ok "T10.3 vault backups exist ($n)"; else bad "T10.3 no vault backup found"; fi
n=$(ls "$PM_BACKUP_DIR" | grep -c '^users\.txt\..*\.bak$')
if [ "$n" -ge 1 ]; then ok "T10.4 user-file backup exists ($n)"; else bad "T10.4 no user-file backup found"; fi
eq    "T10.5 backups are mode 600"  "$(stat -c %a "$PM_BACKUP_DIR/$(ls "$PM_BACKUP_DIR" | grep '^vault_alice' | head -1)")" "600"
latest=$(ls -1 "$PM_BACKUP_DIR"/vault_alice.txt.*.bak | sort | tail -1)
cp "$latest" "$(f vault_alice.txt)"
out=$({ login alice "$PW"; printf '%s\n' 2 6 3; } | run)
has   "T10.6 restoring the latest backup brings the deleted entry back" "$out" "Site: github | Username: alice_gh"

new_env t10b
mkdir -p "$PM_BACKUP_DIR"
: > "$PM_BACKUP_DIR/vault_alice.txt.txt.20200101-000000.bak"   # other file's backup name
for i in $(seq 0 24); do : > "$PM_BACKUP_DIR/vault_alice.txt.20200101-0000$(printf '%02d' "$i").bak"; done
{ reg alice "$PW"; login alice "$PW"
  printf '%s\n' 1 github alice_gh alicepass1
  printf '%s\n' 1 mail alice_ml alicepass2
  printf '%s\n' 6 3; } | run > /dev/null
eq    "T10.7 old backups are rotated out (keeps 20)"     "$(ls "$PM_BACKUP_DIR" | grep -c '^vault_alice\.txt\.[0-9]\{8\}-[0-9]\{6\}\.bak$')" "20"
if [ -e "$PM_BACKUP_DIR/vault_alice.txt.20200101-000000.bak" ]; then bad "T10.8 oldest backup removed"; else ok "T10.8 oldest backup removed"; fi

if [ -e "$PM_BACKUP_DIR/vault_alice.txt.txt.20200101-000000.bak" ]; then ok "T10.9 rotation leaves another file's similarly named backup alone"; else bad "T10.9 rotation deleted an unrelated backup"; fi

# ---- T11 session timeout ----
echo "T11 inactivity logout (test build: 3 seconds)"
new_env t11
{ reg alice "$PW"; } | run > /dev/null
out=$({ login alice "$PW"; printf '%s\n' 2; sleep 6; printf '%s\n' 2; printf '3\n'; } | run)
has   "T11.1 command after the idle time is not run"       "$out" "Session expired after inactivity"
eq    "T11.2 only the first list command ran"              "$(count "$out" 'Stored credentials:')" "1"
file_has "T11.3 timeout is logged"                         "$(f password_manager.log)" "event=SESSION_TIMEOUT user=alice"
out=$({ login alice "$PW"; printf '%s\n' 2; sleep 2; printf '%s\n' 2; sleep 2; printf '%s\n' 2; printf '%s\n' 6 3; } | run)
hasnt "T11.4 activity within the window keeps the session"  "$out" "Session expired"
has   "T11.5 ...and the session still ends with a normal logout" "$out" "Logged out."

out=$({ login alice "$PW"; printf '%s\n' 1; sleep 6; } | run)
has   "T11.6 timeout also ends the session while waiting at a prompt (no keypress needed)" "$out" "Session expired after inactivity"
out=$({ login alice "$PW"; printf '%s\n' 1 github; sleep 6; printf '%s\n' alice_gh pass1234; printf '3\n'; } | run)
has   "T11.7 timeout in the middle of adding a credential ends the session" "$out" "Session expired after inactivity"
hasnt "T11.8 ...and nothing is saved afterwards" "$out" "Credential saved."

# ---- T12 process hardening ---
echo "T12 process hardening"
new_env t12
if [ -r /proc/self/limits ]; then
    mkfifo "$D/in"
    "$BIN" < "$D/in" > /dev/null 2>&1 &
    pid=$!
    exec 3> "$D/in"
    sleep 0.5
    lim=$(grep 'Max core file size' "/proc/$pid/limits" 2>/dev/null | awk '{print $5, $6}')
    eq "T12.1 core dumps are disabled (limit 0)" "$lim" "0 0"
    printf '3\n' >&3
    exec 3>&-
    wait "$pid" 2>/dev/null
else
    echo "  skip  T12 (/proc not available)"
fi

# ---- T13 two instances at the same time ---------------------------------------
echo "T13 concurrent instances do not overwrite each other"
new_env t13
{ reg alice "$PW"; } | run > /dev/null
for i in 1 2 3 4 5 6; do
    { login alice "$PW"; printf '%s\n' 1 "site$i" "user$i" "pass$i"; printf '%s\n' 6 3; } | run > /dev/null &
done
wait
out=$({ login alice "$PW"; printf '%s\n' 2 6 3; } | run)
eq    "T13.1 six sessions of one user each added an entry; none was lost" "$(count "$out" 'Site: site')" "6"
new_env t13b
for i in 1 2 3; do { reg carol "$PW"; printf '3\n'; } | run > /dev/null & done
wait
eq    "T13.2 the same name registered by three instances at once exists only once" "$(grep -c '^carol ' "$(f users.txt)")" "1"

# ---- T14 names are case-sensitive ---------------------------------------------
echo "T14 usernames are case-sensitive"
new_env t14
out=$({ reg Alice "$PW"; reg alice bobspassword1; login ALICE "$PW"; login Alice "$PW"; printf '%s\n' 1 github u1 p1; printf '%s\n' 6 3; } | run)
eq    "T14.1 'Alice' and 'alice' are two separate accounts" "$(wc -l < "$(f users.txt)" | tr -d ' ')" "2"
has   "T14.2 login with the exact name works"               "$out" "Login successful!"
has   "T14.3 login with a different capitalisation fails"   "$out" "Login failed."
if [ -f "$(f vault_Alice.txt)" ] && [ ! -e "$(f vault_alice.txt)" ]; then ok "T14.4 the vault file keeps the exact name"; else bad "T14.4 vault file name wrong"; fi

# ---- T15 reveal needs a terminal (normal build) ----
if [ -n "$REAL_BIN" ]; then
    echo "T15 reveal is refused when the output is not a terminal"
    new_env t15
    out=$({ reg alice "$PW"; login alice "$PW"
            printf '%s\n' 1 gmail me secret123 3 6 3; } | "$REAL_BIN" 2>&1)
    has   "T15.1 reveal refused when output is a pipe" "$out" "only works when the output is a terminal"
    hasnt "T15.2 the password is not printed"          "$out" "secret123"
fi

# ---- T16 existing data folder is checked ----
echo "T16 an existing data folder is checked"
new_env t16
mkdir -p "$PM_DATA_DIR" && chmod 755 "$PM_DATA_DIR"
printf '3\n' | run >/dev/null
eq  "T16.1 a too-open data folder is tightened to 700" "$(stat -c %a "$PM_DATA_DIR")" "700"
new_env t16b
mkdir -p "$(dirname "$PM_DATA_DIR")" && : > "$PM_DATA_DIR"     # a file, not a folder
out=$(printf '3\n' | run)
has "T16.2 a file in place of the data folder is refused"  "$out" "Data directory problem"

# ---- summary ----
echo
if [ "$FAIL" -eq 0 ]; then
    echo "ALL PASSED ($PASS checks)"
    exit 0
fi
echo "FAILED: $FAIL of $((PASS + FAIL)) checks"
exit 1