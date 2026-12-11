so first of all we see id of user
```console
level05@snowcrash:~$ ls -la /opt/snowcrash/level05/
uid=1006(level05) gid=1008(level05) groups=1008(level05),986(metaverse),1001(levelgroup)
```

we notice that we have unfimilaier group `metaverse`. so we start to recon with both flag05 and metaverse

```console
level05@snowcrash:~$ find / -user flag05 -o -group flag05 -o -group metaverse 2>/dev/null
/home/flag05 # no access
/opt/snowcrash/level05
/opt/snowcrash/level05/metaverse.wasm
```

we found out that we have file `metaverse.wasm` in `/opt/snowcrash/level05` directory. we check level05 content first

```console
level05@snowcrash:/opt/snowcrash/level05$ ls -l
total 8
-rw-rw-r-- 1 root metaverse 286 Jun  9  2026 metaverse.wasm
-rw-r--r-- 1 root root      855 Jun  9  2026 metaverse.wat
```

