### Level00 -> Level01

#### 1.Filesystem
first of all we needs to search for all files of the target
> $> find / \( -user flag00 -o -group flag00 \) 2>/dev/null
/home/flag00
/opt/snowcrash/level00/hiro

so now we list and see what it is

>$> ls -l /home/flag00 /opt/snowcrash/level00/hiro
>-r-sr-x--- 1 flag00 level00 27112 Jun  9 19:03 /opt/snowcrash/level00/hiro
ls: cannot open directory '/home/flag00': Permission denied

we notice that we can't access home directory of flag00 account so we ignore it
and now we end up with a file that is of type SUID and the group level00 is also our user group and means our user have execution permission for the SUID.

we try first to execute it and see what happen:
>$> /opt/snowcrash/level00/hiro
>level00@snowcrash:~$ /opt/snowcrash/level00/hiro
[*] Checking credentials...
[*] Access granted — welcome, flag00
flag00@snowcrash:~$

after executon we found ourself inside another shell and when we invistigate which shell user owner is by executing:
>$> whoami
>flag00

but afterwards i didn't find any usefulness around this so i had to see binary strings if there's anything useful and found out there was a token indeed that leads to the next level.

### Level 01 -> 02
we enumerate for flag01 as we did before:
>$> find / -user flag01 -o -group flag01 2>/dev/null
>/proc/673
/proc/673/task
/proc/673/task/673
/proc/673/task/673/fd
/proc/673/task/673/fdinfo
/proc/673/task/673/ns
/proc/673/task/673/net
/proc/673/task/673/environ
/proc/673/task/673/auxv
/proc/673/task/673/status
/proc/673/task/673/personality
/proc/673/task/673/limits
/proc/673/task/673/sched
/proc/673/task/673/comm
/proc/673/task/673/syscall
/proc/673/task/673/cmdline
/proc/673/task/673/stat
/proc/673/task/673/statm
/proc/673/task/673/maps
/proc/673/task/673/children
/proc/673/task/673/numa_maps
/proc/673/task/673/mem
/proc/673/task/673/cwd
/proc/673/task/673/root
/proc/673/task/673/exe
/proc/673/task/673/mounts
/proc/673/task/673/mountinfo
/proc/673/task/673/clear_refs
/proc/673/task/673/smaps
/proc/673/task/673/smaps_rollup
/proc/673/task/673/pagemap
/proc/673/task/673/attr
/proc/673/task/673/attr/current
/proc/673/task/673/attr/prev
/proc/673/task/673/attr/exec
/proc/673/task/673/attr/fscreate
/proc/673/task/673/attr/keycreate
/proc/673/task/673/attr/sockcreate
/proc/673/task/673/attr/smack
/proc/673/task/673/attr/smack/current
/proc/673/task/673/attr/apparmor
/proc/673/task/673/attr/apparmor/current
/proc/673/task/673/attr/apparmor/prev
/proc/673/task/673/attr/apparmor/exec
/proc/673/task/673/wchan
/proc/673/task/673/stack
/proc/673/task/673/schedstat
/proc/673/task/673/latency
/proc/673/task/673/cpuset
/proc/673/task/673/cgroup
/proc/673/task/673/cpu_resctrl_groups
/proc/673/task/673/oom_score
/proc/673/task/673/oom_adj
/proc/673/task/673/oom_score_adj
/proc/673/task/673/loginuid
/proc/673/task/673/sessionid
/proc/673/task/673/io
/proc/673/task/673/uid_map
/proc/673/task/673/gid_map
/proc/673/task/673/projid_map
/proc/673/task/673/setgroups
/proc/673/task/673/patch_state
/proc/673/task/673/arch_status
/proc/673/task/673/ksm_merging_pages
/proc/673/task/673/ksm_stat
/proc/673/fd
/proc/673/map_files
/proc/673/fdinfo
/proc/673/ns
/proc/673/net
/proc/673/environ
/proc/673/auxv
/proc/673/status
/proc/673/personality
/proc/673/limits
/proc/673/sched
/proc/673/autogroup
/proc/673/timens_offsets
/proc/673/comm
/proc/673/syscall
/proc/673/cmdline
/proc/673/stat
/proc/673/statm
/proc/673/maps
/proc/673/numa_maps
/proc/673/mem
/proc/673/cwd
/proc/673/root
/proc/673/exe
/proc/673/mounts
/proc/673/mountinfo
/proc/673/mountstats
/proc/673/clear_refs
/proc/673/smaps
/proc/673/smaps_rollup
/proc/673/pagemap
/proc/673/attr
/proc/673/attr/current
/proc/673/attr/prev
/proc/673/attr/exec
/proc/673/attr/fscreate
/proc/673/attr/keycreate
/proc/673/attr/sockcreate
/proc/673/attr/smack
/proc/673/attr/smack/current
/proc/673/attr/apparmor
/proc/673/attr/apparmor/current
/proc/673/attr/apparmor/prev
/proc/673/attr/apparmor/exec
/proc/673/wchan
/proc/673/stack
/proc/673/schedstat
/proc/673/latency
/proc/673/cpuset
/proc/673/cgroup
/proc/673/cpu_resctrl_groups
/proc/673/oom_score
/proc/673/oom_adj
/proc/673/oom_score_adj
/proc/673/loginuid
/proc/673/sessionid
/proc/673/coredump_filter
/proc/673/io
/proc/673/uid_map
/proc/673/gid_map
/proc/673/projid_map
/proc/673/setgroups
/proc/673/timers
/proc/673/timerslack_ns
/proc/673/patch_state
/proc/673/arch_status
/proc/673/ksm_merging_pages
/proc/673/ksm_stat
/sys/fs/cgroup/system.slice/gargoyle.service/memory.pressure
/home/flag01

from above result we ignore proc sub directories and home directory and we end up with following:
`/sys/fs/cgroup/system.slice/gargoyle.service/memory.pressure`
this automatically means there's service running owned by flag01 account called `gargoyle` 
we list the service and see what we have:
>$> systemctl status gargoyle.service
>gargoyle.service - Snow Crash level01 — Gargoyle data collector
     Loaded: loaded (/etc/systemd/system/gargoyle.service; enabled; preset: enabled)
     Active: active (running) since Sun 2026-11-29 04:23:47 UTC; 50min ago
    Process: 565 ExecStart=/opt/snowcrash/level01/gargoyle kooda7puivaav1idi4f57q8iq0 (code=exited, status=0/SUCCESS)
   Main PID: 673 (kworker/0:1H)
      Tasks: 1 (limit: 2263)
     Memory: 228.0K (peak: 832.0K)
        CPU: 39ms
     CGroup: /system.slice/gargoyle.service
             └─673 /opt/snowcrash/level01/gargoyle kooda7puivaav1idi4f57q8iq0

we immediatly notice that gargoyle service run by binary with argument and it's has a token in that. so we trying it and see if it's account token. and we it works and it was account token leaked as service binary execution start as argument.

### Level 02 -> 03
we enumerate for flag02 as we did before:
>$> find / -user flag02 -o -group flag02 2>/dev/null
>/proc/573
/proc/573/task
/proc/573/task/573
/proc/573/task/573/fd
/proc/573/task/573/fdinfo
/proc/573/task/573/ns
/proc/573/task/573/net
/proc/573/task/573/environ
/proc/573/task/573/auxv
/proc/573/task/573/status
/proc/573/task/573/personality
/proc/573/task/573/limits
/proc/573/task/573/sched
/proc/573/task/573/comm
/proc/573/task/573/syscall
/proc/573/task/573/cmdline
/proc/573/task/573/stat
/proc/573/task/573/statm
/proc/573/task/573/maps
/proc/573/task/573/children
/proc/573/task/573/numa_maps
/proc/573/task/573/mem
/proc/573/task/573/cwd
/proc/573/task/573/root
/proc/573/task/573/exe
/proc/573/task/573/mounts
/proc/573/task/573/mountinfo
/proc/573/task/573/clear_refs
/proc/573/task/573/smaps
/proc/573/task/573/smaps_rollup
/proc/573/task/573/pagemap
/proc/573/task/573/attr
/proc/573/task/573/attr/current
/proc/573/task/573/attr/prev
/proc/573/task/573/attr/exec
/proc/573/task/573/attr/fscreate
/proc/573/task/573/attr/keycreate
/proc/573/task/573/attr/sockcreate
/proc/573/task/573/attr/smack
/proc/573/task/573/attr/smack/current
/proc/573/task/573/attr/apparmor
/proc/573/task/573/attr/apparmor/current
/proc/573/task/573/attr/apparmor/prev
/proc/573/task/573/attr/apparmor/exec
/proc/573/task/573/wchan
/proc/573/task/573/stack
/proc/573/task/573/schedstat
/proc/573/task/573/latency
/proc/573/task/573/cpuset
/proc/573/task/573/cgroup
/proc/573/task/573/cpu_resctrl_groups
/proc/573/task/573/oom_score
/proc/573/task/573/oom_adj
/proc/573/task/573/oom_score_adj
/proc/573/task/573/loginuid
/proc/573/task/573/sessionid
/proc/573/task/573/io
/proc/573/task/573/uid_map
/proc/573/task/573/gid_map
/proc/573/task/573/projid_map
/proc/573/task/573/setgroups
/proc/573/task/573/patch_state
/proc/573/task/573/arch_status
/proc/573/task/573/ksm_merging_pages
/proc/573/task/573/ksm_stat
/proc/573/fd
/proc/573/map_files
/proc/573/fdinfo
/proc/573/ns
/proc/573/net
/proc/573/environ
/proc/573/auxv
/proc/573/status
/proc/573/personality
/proc/573/limits
/proc/573/sched
/proc/573/autogroup
/proc/573/timens_offsets
/proc/573/comm
/proc/573/syscall
/proc/573/cmdline
/proc/573/stat
/proc/573/statm
/proc/573/maps
/proc/573/numa_maps
/proc/573/mem
/proc/573/cwd
/proc/573/root
/proc/573/exe
/proc/573/mounts
/proc/573/mountinfo
/proc/573/mountstats
/proc/573/clear_refs
/proc/573/smaps
/proc/573/smaps_rollup
/proc/573/pagemap
/proc/573/attr
/proc/573/attr/current
/proc/573/attr/prev
/proc/573/attr/exec
/proc/573/attr/fscreate
/proc/573/attr/keycreate
/proc/573/attr/sockcreate
/proc/573/attr/smack
/proc/573/attr/smack/current
/proc/573/attr/apparmor
/proc/573/attr/apparmor/current
/proc/573/attr/apparmor/prev
/proc/573/attr/apparmor/exec
/proc/573/wchan
/proc/573/stack
/proc/573/schedstat
/proc/573/latency
/proc/573/cpuset
/proc/573/cgroup
/proc/573/cpu_resctrl_groups
/proc/573/oom_score
/proc/573/oom_adj
/proc/573/oom_score_adj
/proc/573/loginuid
/proc/573/sessionid
/proc/573/coredump_filter
/proc/573/io
/proc/573/uid_map
/proc/573/gid_map
/proc/573/projid_map
/proc/573/setgroups
/proc/573/timers
/proc/573/timerslack_ns
/proc/573/patch_state
/proc/573/arch_status
/proc/573/ksm_merging_pages
/proc/573/ksm_stat
/sys/fs/cgroup/system.slice/kourier.service/memory.pressure
/tmp/kourier_delivery.tmp
/home/flag02

ignoring proc/ and home dir we end up with 2 interesting files:
>/sys/fs/cgroup/system.slice/kourier.service/memory.pressure
>/tmp/kourier_delivery.tmp

first path is kourier service that launch daemon service and second file as we can see has kourier name under tmp let's invistigate this first and see what's content we end up with
> qi0mauch9ahksha8b6dfe3p0kq

and this looks like a flag let's test it and it works!
token: qi0mauch9ahksha8b6dfe3p0kq

### Level 03 -> 04
we enumerate for flag03 as we did before:
>$> find / -user flag03 -o -group flag03 2>/dev/null
/home/flag03 (can't access)
/etc/burbclave (can't access)
/opt/snowcrash/level03/CMakeLists.txt

both first result have no access only thrid file we can read.

token: b209ea91ad7a5c2a0b0f4e195ca4

### Level 03 -> 04
we enumerate for flag03 as we did before:
>$> find / -user flag03 -o -group flag03 2>/dev/null
/home/flag03 (can't access)
/var/log/babel
/var/log/babel/babel.log
/var/lib/babel
/var/lib/babel/output.conf
/var/lib/babel/output.conf.bak
/var/lib/babel/output.conf.sha256

### Level 04 -> 05
we enumerate for flag04 as we did before:
>$> find / -user flag04 -o -group flag04 2>/dev/null
/home/flag04 (can't access)
/var/log/babel
/var/log/babel/babel.log
/var/lib/babel
/var/lib/babel/output.conf
/var/lib/babel/output.conf.bak
/var/lib/babel/output.conf.sha256

from this we find babel process running and we have access to, to check what nature it's this process we can check first service.

>$> systemctl status babel
>○ babel.service - Babel configuration generator (one-shot)
     Loaded: loaded (/etc/systemd/system/babel.service; static)
     Active: inactive (dead) since Tue 2026-12-08 12:25:40 UTC; 26s ago
TriggeredBy: ● babel.timer
    Process: 110703 ExecStart=/opt/snowcrash/level04/babel.sh (code=exited, status=0/SUCCESS)
   Main PID: 110703 (code=exited, status=0/SUCCESS)
        CPU: 333ms

as we can see it's service beinged exeucted by bable.timer every minute that execute a script called 'babel.sh'.

>$> systemctl cat babel.service
># /etc/systemd/system/babel.service
[Unit]
Description=Babel configuration generator (one-shot)
After=network.target
[Service]
Type=oneshot
User=flag04
ExecStart=/opt/snowcrash/level04/babel.sh
StandardOutput=journal
StandardError=journal

from here we notice that the service is run by user flag04.

let's check script permission:
>$> ls -l /opt/snowcrash/level04/babel.sh
>-rwxr-xr-x 1 root root 4241 Jun  9 19:03 /opt/snowcrash/level04/babel.sh

it's readable and now we investigate the script content and see the finding.
ne2searoevaevoem4ov4ar8ap
