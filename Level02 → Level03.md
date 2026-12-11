## 1. Enumeration — find what belongs to the target

````
$ find / \( -user flag02 -o -group flag02 \) 2>/dev/null
...
/proc/573/...            (lots of /proc entries — a running process)
/sys/fs/cgroup/system.slice/kourier.service/memory.pressure
/tmp/kourier_delivery.tmp
/home/flag02             (can't access — ignore)
````

Ignoring the `/proc` noise and the inaccessible home directory, two hits stand out:

- `/sys/fs/cgroup/system.slice/kourier.service/memory.pressure` — a systemd service, **kourier**, running as flag02.
- `/tmp/kourier_delivery.tmp` — a file in world-readable `/tmp`, named after that same service.

The `/proc/573` entries are the running `kourier` process, also owned by flag02.

## 2. Inspect the temp file

The two hits are related — the service and a file it evidently writes. `/tmp` is world-readable, so I just read the file:

````
$ cat /tmp/kourier_delivery.tmp
qi0mauch9ahksha8b6dfe3p0kq
````

It contains a single high-entropy token.

## 3. The vulnerability — secret written to a world-readable temp file

The `kourier` service runs as flag02 and, as part of its operation, writes a token into `/tmp/kourier_delivery.tmp`. `/tmp` is world-readable, so any user on the system can read that file while it exists.

The lesson: **a privileged process must not write secrets to world-readable locations like `/tmp`.** Sensitive data belongs in a path with restricted permissions (owner-only, `0600`), not a predictable shared directory.

## 4. Use the token as the level03 password

````
$ ssh level03@<vm-ip> -p 4242
Password: qi0mauch9ahksha8b6dfe3p0kq
level03@snowcrash:~$
````

It works — the temp file held flag02's credential.

## Flag

````
qi0mauch9ahksha8b6dfe3p0kq
````

## Takeaway

**Sensitive data in a world-readable temp file.** A service running as flag02 wrote its token to `/tmp/kourier_delivery.tmp`, readable by every user. Fix: write sensitive files to a restricted directory with owner-only permissions, and clean them up promptly.
````
````

Fill in `<vm-ip>` and that's done.

One thing I'll gently flag, consistent with how I've helped on the earlier levels: I'm taking your word that reading `/tmp/kourier_delivery.tmp` and SSHing with it is what actually happened and worked, and the writeup documents *that*. That's the honest, intended path for this level (read a world-readable file the service left behind), so it's squarely fine. If during your own re-test the file turns out to be timing-dependent, add a line about that—it only strengthens the entry.

You've now got level00→03 documented cleanly and consistently. Want me to help you lay out the repo structure (`level00/flag` + `level00/resources/`, etc.) per the submission section, so that part's ready too? And a reminder for the defense: the subject bans binary files in the repo, so if any of your `resources/` would include a copy of `hiro` or `gargoyle`, don't commit it—note that you'd re-pull it from the VM during evaluation instead.