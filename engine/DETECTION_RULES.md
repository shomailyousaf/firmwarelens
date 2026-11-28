# FirmwareLens detection rules

Generated from `engine/rules.py` by `python -m engine.rules_file`. Do not edit by hand.

Every rule has a fixed **threshold** (exactly when it fires), a **reason** (why a match matters) and a list
of what is **set aside** as harmless. Set-aside matches are never dropped silently: they are listed under
`suppressed` in the report with the reason. The same firmware and the same settings always give the same result.

| Rule | Name | Severity | Confidence | Category |
|---|---|---|---|---|
| CRED-001 | Account with empty password | critical | high | credentials |
| SEC-001 | Private key in image | critical | high | secrets |
| START-002 | Download and run at boot | critical | high | startup |
| CFG-002 | SSH empty passwords allowed | high | high | config |
| CFG-003 | Telnet service enabled | high | high | config |
| CRED-002 | Weak password hash | high | high | credentials |
| MAN-001 | File differs from manifest hash | high | high | manifest |
| SEC-002 | Hard-coded password or token | high | medium | secrets |
| SEC-003 | Cloud access key | high | high | secrets |
| START-001 | Remote shell started at boot | high | high | startup |
| CFG-001 | SSH root login allowed | medium | high | config |
| ENT-001 | Packed-looking binary | medium | medium | entropy |
| START-003 | Program run from a writable folder at boot | medium | medium | startup |
| MAN-002 | File not listed in manifest | low | high | manifest |
| STR-001 | Hard-coded public IP address | low | medium | strings |
| STR-002 | Plain HTTP URL | info | medium | strings |

## CFG-001: SSH root login allowed

- **Severity / confidence:** medium / high
- **What it looks for:** sshd_config sets PermitRootLogin yes.
- **Threshold (when it fires):** In a file named sshd_config, a line that sets PermitRootLogin to yes (any case, with space or =).
- **Why it matters:** Root can then be attacked directly over the network with password guesses.
- **Set aside as harmless:** Other values (no, prohibit-password, without-password); a commented line.

## CFG-002: SSH empty passwords allowed

- **Severity / confidence:** high / high
- **What it looks for:** sshd_config sets PermitEmptyPasswords yes.
- **Threshold (when it fires):** In a file named sshd_config, a line that sets PermitEmptyPasswords to yes.
- **Why it matters:** Accounts without a password can then log in over SSH.
- **Set aside as harmless:** Other values; a commented line.

## CFG-003: Telnet service enabled

- **Severity / confidence:** high / high
- **What it looks for:** inetd.conf starts a telnet service.
- **Threshold (when it fires):** In a file named inetd.conf, a line whose service is telnet or that runs telnetd or in.telnetd.
- **Why it matters:** Telnet sends passwords and commands in clear text.
- **Set aside as harmless:** A commented line.

## CRED-001: Account with empty password

- **Severity / confidence:** critical / high
- **What it looks for:** An account in passwd or shadow has no password set.
- **Threshold (when it fires):** In a file named passwd or shadow, an account whose password field (the second field) is empty.
- **Why it matters:** An account with no password can be logged into by anyone.
- **Set aside as harmless:** Locked accounts (*, !, !!) and 'x' (password kept in shadow) are not empty. Commented lines are skipped.

## CRED-002: Weak password hash

- **Severity / confidence:** high / high
- **What it looks for:** An account uses a DES or MD5 password hash, which is quick to crack.
- **Threshold (when it fires):** In a file named passwd or shadow, a password field that starts with $1$ or $apr1$ (MD5) or is a 13-character classic DES hash.
- **Why it matters:** These hashes can be cracked in seconds or minutes with ordinary hardware.
- **Set aside as harmless:** Locked accounts and modern hashes ($5$, $6$, $y$ ...). Commented lines are skipped.

## ENT-001: Packed-looking binary

- **Severity / confidence:** medium / medium
- **What it looks for:** A binary has entropy at or above the threshold and is not a known compressed format.
- **Threshold (when it fires):** Entropy of at least 7.2 bits per byte (setting entropy_threshold) on a file of at least 1024 bytes (setting entropy_min_bytes) whose type is elf or binary.
- **Why it matters:** Packed or encrypted programs hide their contents from every other check, so they need a human look.
- **Set aside as harmless:** Known compressed formats (zip, gzip, bzip2, xz, zstd, squashfs, png, jpeg, gif) are compressed on purpose. Text files are never called packed.

## MAN-001: File differs from manifest hash

- **Severity / confidence:** high / high
- **What it looks for:** A file's SHA-256 does not match the value declared in manifest.json.
- **Threshold (when it fires):** The SHA-256 measured for a file differs from the one declared for the same path in manifest.json. Skipped if there is no manifest or it declares no hashes.
- **Why it matters:** A file that changed after the manifest was written may have been tampered with or replaced.
- **Set aside as harmless:** Nothing. A hash is either equal or not.

## MAN-002: File not listed in manifest

- **Severity / confidence:** low / high
- **What it looks for:** The snapshot contains a file that manifest.json does not declare.
- **Threshold (when it fires):** A file is present in the snapshot but its path is not declared in manifest.json. Skipped if there is no manifest or it declares no hashes. manifest.json itself is never reported.
- **Why it matters:** An undeclared file may have been added after the image was approved.
- **Set aside as harmless:** Nothing. Undeclared files are always reported.

## SEC-001: Private key in image

- **Severity / confidence:** critical / high
- **What it looks for:** A PEM private key block is stored in the firmware.
- **Threshold (when it fires):** A PEM header line '-----BEGIN ... PRIVATE KEY-----' (RSA, EC, OPENSSH, ENCRYPTED or plain) in a text file or in the readable strings of a program. Only the header is shown, never key data.
- **Why it matters:** Every device with this image shares the key, so one leak exposes all of them.
- **Set aside as harmless:** Nothing. Public keys and certificates have different headers and are not matched.

## SEC-002: Hard-coded password or token

- **Severity / confidence:** high / medium
- **What it looks for:** A password, secret, token or API key is assigned a literal value.
- **Threshold (when it fires):** A name that ends in password, passwd, secret, secret_key, token or api_key (any case, - or _ allowed), followed by = or :, with a non-empty value in a text file.
- **Why it matters:** Anyone who can download the firmware can read the value and use it.
- **Set aside as harmless:** A commented line in a config or script; placeholder values (CHANGE_ME, <your-token-here>, YOUR_API_KEY, ${VAR}, $VAR, true, none, xxxx ...); empty values.

## SEC-003: Cloud access key

- **Severity / confidence:** high / high
- **What it looks for:** A string matches the format of a cloud provider access key id.
- **Threshold (when it fires):** A string of 20 characters that starts with AKIA or ASIA followed by 16 capital letters or digits, in a text file or in the readable strings of a program.
- **Why it matters:** A cloud access key id lets someone start using the owner's cloud account.
- **Set aside as harmless:** The published documentation examples (AKIAIOSFODNN7EXAMPLE and any key ending in EXAMPLE). Commented lines are NOT set aside: a leaked key stays leaked.

## START-001: Remote shell started at boot

- **Severity / confidence:** high / high
- **What it looks for:** A startup script launches telnetd or a listening netcat shell.
- **Threshold (when it fires):** In a startup script (etc/init.d/*, etc/rc*, etc/inittab), a command that starts telnetd, or a netcat (nc, ncat, netcat) that listens (-l) and runs a program (-e or -c).
- **Why it matters:** A remote shell at every boot gives anyone on the network a way in.
- **Set aside as harmless:** A commented-out line ('the line is commented out, so it does not run'). Names that only appear as an argument, such as -x /usr/sbin/telnetd or an echo, are not commands. A listening netcat that runs nothing is not a shell.

## START-002: Download and run at boot

- **Severity / confidence:** critical / high
- **What it looks for:** A startup script downloads a file and runs it.
- **Threshold (when it fires):** In a startup script, wget or curl piped into sh/bash/ash/ksh, or a file downloaded with wget, curl, tftp or ftpget (saved with -O, -o or -l) and then started on the same or a later line.
- **Why it matters:** The device would run whatever the remote server sends at every boot.
- **Set aside as harmless:** A commented-out line. A download that is only saved and never started is not reported.

## START-003: Program run from a writable folder at boot

- **Severity / confidence:** medium / medium
- **What it looks for:** A startup script runs a program from /tmp, /var/tmp or /dev/shm.
- **Threshold (when it fires):** In a startup script, a command that starts a program located in /tmp, /var/tmp or /dev/shm.
- **Why it matters:** Any process can write to these folders, so an attacker can put a program there and have it started at boot.
- **Set aside as harmless:** A commented-out line. Folders used only as arguments (cd /tmp, chmod +x /tmp/x, > /tmp/log) do not run anything.

## STR-001: Hard-coded public IP address

- **Severity / confidence:** low / medium
- **What it looks for:** A script or config refers to a fixed public IP address.
- **Threshold (when it fires):** A dotted IPv4 address (four numbers from 0 to 255) in a text file, or in the readable strings of a program, that is a public address.
- **Why it matters:** A fixed public address ties the device to a server the owner may not control and cannot be changed without a new image.
- **Set aside as harmless:** Private, loopback, link-local, reserved and multicast addresses; an address right after a version label (version, ver, build ...); a commented line in a config or script.

## STR-002: Plain HTTP URL

- **Severity / confidence:** info / medium
- **What it looks for:** A file refers to an http:// address, which is not encrypted in transit.
- **Threshold (when it fires):** An http:// address (not https) in a text file, or in the readable strings of a program. At most 5 distinct addresses are listed per program.
- **Why it matters:** Traffic to an http:// address is not encrypted, so it can be read or changed on the way.
- **Set aside as harmless:** localhost, loopback, example.com/.net/.org, .test, .local and similar documentation or local hosts; XML namespace names such as www.w3.org; a commented line in a config or script.
