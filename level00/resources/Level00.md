## 1. Enumeration — find what belongs to the target

The goal is to read a file only `flag00` can read, so first I look for
everything owned by `flag00`:

$ find / \( -user flag00 -o -group flag00 \) 2>/dev/null
/home/flag00
/opt/snowcrash/level00/hiro

## 2. Inspect the candidates

$ ls -l /home/flag00 /opt/snowcrash/level00/hiro
-r-sr-x--- 1 flag00 level00 27112 Jun  9 19:03 /opt/snowcrash/level00/hiro
ls: cannot open directory '/home/flag00': Permission denied

- `/home/flag00` — I can't list it, so I set it aside.
- `hiro` — permissions `-r-sr-x---`:
  - the `s` in the owner's execute slot = **SUID**, so it runs as its
    owner, `flag00`;
  - owner `flag00`, group `level00` (my group), so as level00 I can
    **read and execute** it.

A SUID binary I can execute, owned by my target, is the obvious lead.

## 3. Run it

$ /opt/snowcrash/level00/hiro
[*] Checking credentials...
[*] Access granted — welcome, flag00
$ whoami
flag00

It drops me into a shell, but the shell is **unusable** — normal commands
don't work — so I can't read the flag from here. Running the binary isn't
the solution by itself.

## 4. Reason about the vulnerability

The binary prints **"Checking credentials"**, so it compares against some
secret value. Two facts matter:

1. the binary is **readable by my group** (`-r-sr-x---`, group `level00`), and
2. a compiled program stores its string literals — including any
   **hardcoded** secret — in plaintext inside the file.

So if the credential is baked into the binary rather than hashed or fetched
at runtime, I can read it straight out of the file. The lesson:
**a secret stored in a readable binary is not secret.**

## 5. Extract the secret with `strings`

`strings` prints every printable character sequence in a file. I run it on
the binary and look for anything credential-shaped in the output:

$ strings /opt/snowcrash/level00/hiro
...
@f2av5il02puano7naaf6adaf3a
...

Among the library symbols and UI messages, one string stands out — not a
symbol, not a message, but a high-entropy token:

    @f2av5il02puano7naaf6adaf3a

## 6. Use the token as the level01 password

The binary checks a credential and I've recovered the hardcoded value, so
the natural test is to use it as the next account's SSH password:

$ ssh level01@<vm-ip> -p 4242
Password: f2av5il02puano7naaf6adaf3a
level01@snowcrash:~$

It works — the token is the level01 password.

## Flag

    f2av5il02puano7naaf6adaf3a

## Takeaway

**Hardcoded credential in a readable binary.** The secret the program
checked against was stored in plaintext inside a group-readable executable
and recovered with `strings`. Fix: never embed secrets in a binary —
compiling a value in does not make it private.