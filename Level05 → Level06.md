so first of all we see id of user
```bash
level05@snowcrash:~$ ls -la /opt/snowcrash/level05/
uid=1006(level05) gid=1008(level05) groups=1008(level05),986(metaverse),1001(levelgroup)
```

we notice that we have unfimilaier group `metaverse`. so we start to recon with both flag05 and metaverse

```bash
level05@snowcrash:~$ find / -user flag05 -o -group flag05 -o -group metaverse 2>/dev/null
/home/flag05 # no access
/opt/snowcrash/level05
/opt/snowcrash/level05/metaverse.wasm
```

we found out that we have file `metaverse.wasm` in `/opt/snowcrash/level05` directory. we check level05 content first

```bash
level05@snowcrash:/opt/snowcrash/level05$ ls -l
total 8
-rw-rw-r-- 1 root metaverse 286 Jun  9  2026 metaverse.wasm
-rw-r--r-- 1 root root      855 Jun  9  2026 metaverse.wat
```

we now check services and timers of systemd that runs as flag05

```bash
for u in $(systemctl list-units --type=service,timer --all --no-legend --plain | awk '{print $1}'); do s=$u; [[ $u == *.timer ]] && s=$(systemctl show "$u" -p Unit --value); usr=$(systemctl show "$s" -p User --value); echo "${usr:-root} $u $s"; done | sort | column -t | grep flag05
flag05            metaverse.service                         metaverse.service
flag05            metaverse.timer                           metaverse.service
```

we notice that flag05 have service `metaverse.service` and timer `metaverse.timer` checking service give us this output:
```bash
level05@snowcrash:/opt/snowcrash/level05$ systemctl cat metaverse.service
# /etc/systemd/system/metaverse.service
[Unit]
Description=Metaverse WASM runtime (one-shot)
After=network.target

[Service]
Type=oneshot
User=flag05
ExecStart=/usr/local/bin/wasmtime --dir=/ /opt/snowcrash/level05/metaverse.wasm
StandardOutput=journal
StandardError=journal
```

and `metaverse.timer`:

```bash
level05@snowcrash:/opt/snowcrash/level05$ systemctl cat metaverse.timer
# /etc/systemd/system/metaverse.timer
[Unit]
Description=Metaverse WASM runtime — runs every 30 seconds
Requires=metaverse.service

[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
AccuracySec=1s

[Install]
WantedBy=timers.target
```

so basically every 30 seconds metaverse.service would execute wasmtime on `/opt/snowcrash/level05/metaverse.wasm` binary as flag05. and that file have metaverse as group same as we have so we can modify on it.