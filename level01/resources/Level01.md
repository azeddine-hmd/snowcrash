**Login:** `level01` / `f2av5il02puano7naaf6adaf3a`

## Summary

User **flag01** runs a long-lived process, `gargoyle`, and passes the next level's password to it as a **command-line argument**. On Linux, a process's full command line is exposed by the kernel at `/proc/<PID>/cmdline`, and that file is **readable by any user** — not just the process owner. So we simply read flag01's process arguments and recover the secret. No reverse engineering or exploit code is needed.

---

## 1. The hint

```bash
level01@snowcrash:~$ cat README
Gargoyles never stop collecting.
```

This is a reference to the novel _Snow Crash_: "Gargoyles" are characters who **continuously record and collect** information, even while doing other things. Translated into system terms, that points at something that **runs continuously and keeps processing data** — a background process, a scheduled (cron) job, or a file that keeps growing. The keyword is _continuously running_, so the first place to look is the process list.

---

## 2. Recon: no privileged binary of our own

Before chasing processes, we check the usual escalation path — a binary with elevated permissions we can run directly.

```bash
level01@snowcrash:~$ find / -perm -2000 -type f 2>/dev/null
level01@snowcrash:~$ ls -la /opt/snowcrash/level01/ 2>/dev/null
```

`find / -perm -2000 -type f` searches the whole filesystem for **set-group-ID** binaries (the companion search `-perm -4000` covers set-user-ID). Nothing specific to level01 shows up, and the level01 directory holds no SUID binary we can abuse. So this is not a "run a privileged binary" level — it matches the README hint instead: look at what is _already running_.

---

## 3. Find the continuously-running process

```bash
level01@snowcrash:~$ ps aux
...
flag01       677  0.0  0.0   2684  1224 ?        S    06:54   0:00 /opt/snowcrash/level01/gargoyle kooda7puivaav1idi4f57q8iq0
...
```

`ps aux` lists every process on the system with its owner and full command line. One line stands out: a process owned by **flag01** (the user whose secret we want), running:

```
/opt/snowcrash/level01/gargoyle kooda7puivaav1idi4f57q8iq0
```

Reading it apart:

- `/opt/snowcrash/level01/gargoyle` — the executable.
- `kooda7puivaav1idi4f57q8iq0` — the argument it was launched with.
- `677` — its process ID (PID), which we'll use next.

The argument already looks exactly like a level password. That is the "collected" secret the README hinted at.

---

## 4. Inspect the binary (optional context)

For completeness, we look at the executable itself.

```bash
level01@snowcrash:~$ ls -la /opt/snowcrash/level01/gargoyle
-rwxr-xr-x 1 root root 22656 Jun  9 19:03 /opt/snowcrash/level01/gargoyle

level01@snowcrash:~$ file /opt/snowcrash/level01/gargoyle
/opt/snowcrash/level01/gargoyle: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV),
dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2,
BuildID[sha1]=7a2929f49a428bae92fdec3098d326adf03d3358, for GNU/Linux 3.2.0, not stripped
```

What this tells us:

- `-rwxr-xr-x root root` — readable and executable by everyone, writable only by root.
- `ELF 64-bit ... x86-64` — a normal compiled Linux program for 64-bit Intel/AMD.
- `not stripped` — the symbol table (function names like `main`, etc.) is intact, which would make reverse-engineering easy with `objdump` or a debugger.

That last point is a hint the challenge offers for _reversing_ the binary — **but we don't need it here.** The password isn't hidden inside the program; flag01 handed it to the program in plain sight, on the command line. So we skip reversing entirely and just read the argument.

---

## 5. Read the exposed argument from /proc

Every running process has a virtual directory under `/proc/<PID>/`. The file `/proc/<PID>/cmdline` holds the exact command line the process was started with — and it is **world-readable**.

```bash
level01@snowcrash:~$ cat /proc/677/cmdline
/opt/snowcrash/level01/gargoylekooda7puivaav1idi4f57q8iq0
```

Notice the executable and the argument look glued together with no space. That's because `/proc/<PID>/cmdline` separates arguments with **null bytes** (`\0`), which the terminal prints as nothing. To render it readably, translate the null bytes into spaces:

```bash
level01@snowcrash:~$ tr '\0' ' ' < /proc/677/cmdline; echo
/opt/snowcrash/level01/gargoyle kooda7puivaav1idi4f57q8iq0
```

Now the two arguments are clearly separated, confirming the password passed to `gargoyle`.

---

## 6. The vulnerability

**Process command-line arguments are public.** When flag01 started `gargoyle` with its secret as an argument, the Linux kernel immediately published the full command line at `/proc/677/cmdline`. Unlike the process's memory, that file is readable by **any user on the system**, so a secret passed as a command-line argument is effectively world-readable for as long as the process runs. `ps aux` exposes the same information. Passing a credential on the command line is therefore never safe on a multi-user host.

---

## 7. Flag

The recovered password (flag01's secret / the login for the next level):

```
kooda7puivaav1idi4f57q8iq0
```

```bash
level01@snowcrash:~$ su level02
Password: kooda7puivaav1idi4f57q8iq0
level02@snowcrash:~$
```

**Flag: `kooda7puivaav1idi4f57q8iq0`**

---

## 8. Root cause and remediation

The failure is **secrets passed as command-line arguments** on a shared system. Any one of these fixes removes the exposure:

- **Never pass secrets as arguments.** Command lines are visible to every user through `/proc/<PID>/cmdline` and `ps`.
- **Pass the secret on standard input or through a file** with strict permissions (readable only by the owner), or via a secrets manager / credential store.
- **Environment variables are better than arguments but still not safe** — `/proc/<PID>/environ` is readable by the process owner (and root), so prefer stdin or a protected file over the environment for high-value secrets.