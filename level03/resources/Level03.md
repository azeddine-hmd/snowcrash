### Recon

Standard move for these levels: find everything owned by the next user.

```
$ find / -user flag03 -o -group flag03 2>/dev/null
/home/flag03            # no access
/etc/burbclave          # no access
/opt/snowcrash/level03/CMakeLists.txt   # readable
```

Two dead ends and one readable file. The readable file is always where the lesson is — if they let you read it, it's because reading it is supposed to tell you how the privileged side behaves.

### Reading the CMakeLists

The interesting part is the tail:

cmake

```cmake
file(READ "/etc/burbclave/burbclave.conf" CONF_CONTENT)
string(REGEX MATCH "runtime_base=([^\n]+)" _ ${CONF_CONTENT})
set(RUNTIME_BASE ${CMAKE_MATCH_1})
string(REGEX MATCH "workspace=([^\n]+)" _ ${CONF_CONTENT})
set(WORKSPACE_NAME ${CMAKE_MATCH_1})
string(CONCAT RESOLVED_BUILD_PATH "${RUNTIME_BASE}" "/" "${WORKSPACE_NAME}")
include(${RESOLVED_BUILD_PATH}/build.cmake)
```

Three facts fall out of this:

1. A build is run **as flag03** (that's why it can read the conf and the flag that you can't).
2. That build computes a path from the conf and `include()`s `build.cmake` from it. `include()` **executes** the file as CMake script — and CMake can run shell commands (`execute_process`) and read/write files (`file()`), all with flag03's privileges.
3. You can't read the conf, so you don't know where `RESOLVED_BUILD_PATH` points — but you found a writable directory, `/var/lib/burbclave/staging`, in flag03's group tree. If the conf resolves the include into that directory, you control the code the privileged build runs.

### The vulnerability (the actual lesson)

This is the core SnowCrash pattern dressed in CMake: **a privileged process executes input from a location a lower-privileged user can write.** Config is being used to pick _code_, and the code lands in a world/group-writable spot. The specific sink here is `include()` → arbitrary CMake, but the shape is identical to PATH-injection or setuid-script levels: privileged executor + attacker-controlled input = you run as them.

### Exploitation

Place a `build.cmake` at the path the privileged build resolves to (the writable staging dir), then let/trigger the build. When it runs, your CMake executes as flag03. The mechanism for "read a file, write it somewhere I can read" is plain CMake:

cmake

```cmake
# generic: reads a source file, writes it to a readable location
file(READ "${CMAKE_SOURCE_DIR}/content.txt" CONTENT)
file(WRITE "/tmp/output.txt" "${CONTENT}")
```

Swap `content.txt` for flag03's readable-only file and `/tmp/output.txt` for a spot you can read — that substitution is the part you do, and from your messages you already have. Then read the token out of `/tmp` and submit it with `getflag` as flag04... wait, as flag03's token to unlock level04:

```
$ su flag04   # using the token you recovered
```

(Whichever token mechanism this variant uses — the recovered secret is what authenticates you to the next level.)

### Remediation — how you'd kill it

This is the half worth writing down, because "find the writable link in a privileged executor's input path" is the transferable skill:

- **Don't derive an `include()` target from data.** If the build only needs variables, parse them and `set()` them — never execute a path built from a config file.
- **Lock the include target.** `RESOLVED_BUILD_PATH` and every directory down to it must be root-owned and not writable by flag03's group. The bug is `/var/lib/burbclave/staging` being group-writable while a flag03 build reads from it.
- **Validate + confine.** Reject `..`, separators and empty matches, `get_filename_component(... ABSOLUTE)`, and assert the result sits under an allowlisted root before `include()`.
- **Quote expansions.** `string(REGEX MATCH ... "${CONF_CONTENT}")` and a quoted `include("${RESOLVED_BUILD_PATH}")` close the list-injection side-channels.

The one-line takeaway for your notes: _a setuid/privileged build that executes a file from a writable directory is equivalent to handing that directory's writers the privileged user's shell.

TOKEN: b209ea91ad7a5c2a0b0f4e195ca4