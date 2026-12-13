Password to log in : s5cAhoAfNT9GrgqykhZavyBg9   (the level08 flag)
Target : make the SUID binary da5id accept a <token> so it prints flag09.

Summary : da5id is a SUID binary owned by flag09. It takes one <token>
argument. First it enforces a "policy" (a minimum-entropy gate: enough length
AND character variety). Then it validates the token byte by byte against an
expected value, keeping a 32-bit fingerprint (fp). The secret token is left in
the binary as plaintext, so `strings` reveals it: "Iheartpwnage". Feeding that
token passes both gates and prints the flag.

Note: the binary/source was not disassembled here, so the policy details and
the fingerprint algorithm are inferred from behaviour and from the strings. The
solution (the hardcoded token) is confirmed working.


1. Recon - identify the target
------------------------------
id ; groups
cat README
ls -la /opt/snowcrash/level09/da5id
file /opt/snowcrash/level09/da5id
    --> README: "Da5id saw something he shouldn't have." (thematic hint: a
        secret that is visible to anyone who looks inside).
    --> da5id is a SUID binary: -r-sr-x--- owned by flag09, group da5id.
    --> The 's' (SUID bit) means it runs as flag09 when we execute it. So if we
        get it to print the flag, it prints flag09's flag with flag09's rights.


2. Observe the basic behaviour
------------------------------
/opt/snowcrash/level09/da5id
    --> Usage: /opt/snowcrash/level09/da5id <token>
    --> it expects exactly one argument: a token.

/opt/snowcrash/level09/da5id test
/opt/snowcrash/level09/da5id AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    --> Token does not meet policy requirements.
    --> a simple/short or repetitive token is rejected BEFORE any real check.


3. Probe the "policy" gate
--------------------------
./da5id ab        --> Token does not meet policy requirements.   (2 chars, varied)
./da5id abc       --> Token does not meet policy requirements.   (3 chars, varied)
./da5id ab1       --> Token does not meet policy requirements.   (3 chars, varied)
./da5id aaaa      --> Token does not meet policy requirements.   (4 chars, repeated)
./da5id AAAA      --> Token does not meet policy requirements.   (4 chars, repeated)

Reasoning:
    --> abc and ab1 are NOT repetitive yet still rejected -> the rule is not
        "no repeated characters".
    --> The common factor in all rejects is they are SHORT (<=4). The long but
        repetitive AAAA...(32) was also rejected.
    --> Best explanation: a MINIMUM TOTAL ENTROPY policy. Total entropy depends
        on BOTH length and character variety (roughly length x variety-per-char):
          - short tokens (ab, abc, ab1) -> too few total bits -> rejected
          - long-but-repeated (AAAA...) -> ~0 variety -> ~0 bits -> rejected
          - a long AND varied token clears the gate.
    --> Useful signal: the policy gate and the real token check have DIFFERENT
        messages. "Token does not meet policy requirements" = failed policy.
        The byte-check messages (see step 4) only appear once policy passes. So
        the message flipping away from "policy requirements" tells you a token
        cleared the policy.

(You do NOT need to fully crack the policy to solve the level - step 5 bypasses
the need to guess a token at all. This step is only to understand the gate.)


4. Extract the strings from the binary
---------------------------------------
strings /opt/snowcrash/level09/da5id | less
Role: compiled binaries still contain their literal text - messages, format
strings, and sometimes hardcoded secrets. strings prints all of it.

Findings:
    --> Format strings that reveal the internal logic:
          checking byte %d ...
          accepted fp=%08x
          rejected at byte %u fp=%08x
        -> the token is validated ONE BYTE AT A TIME, and the program maintains
           a 32-bit fingerprint (fp, printed as 8 hex digits). "rejected at byte
           %u" even tells you WHERE a token first diverges -> this is a byte
           ORACLE (leaks the position of the first wrong byte).
    --> A lone, suspicious literal that is not a message:
          Iheartpwnage
        -> in a token checker, a human-readable value like this is almost
           certainly the hardcoded expected token. This is the "something he
           shouldn't have seen" from the README: a secret in plaintext.


5. Feed the discovered token
----------------------------
/opt/snowcrash/level09/da5id Iheartpwnage
    --> TOKEN ACCEPTED.
    --> Flag: s19q3m3u4toaequegh8ahpicel

Why it works:
    --> "Iheartpwnage" is long and mixed-case, so it clears the entropy POLICY
        gate (step 3).
    --> It is the value the byte-by-byte check expects, so every byte matches
        and the final fingerprint equals the accepted one -> the program reaches
        its "TOKEN ACCEPTED" branch and prints the flag.
    --> Because da5id is SUID flag09, the printed flag is flag09's.


6. Alternative path - the byte oracle (not needed here)
-------------------------------------------------------
If the token were NOT a readable string (e.g. only the fingerprint was stored),
you would use the "rejected at byte %u" leak to rebuild it one byte at a time:
    - fix the confirmed prefix, vary the next byte over candidates that also
      satisfy the entropy policy,
    - the correct byte is the one that advances the "rejected at byte" position
      (or flips to accepted),
    - repeat for each position until "TOKEN ACCEPTED".
This is the same idea as level08's timing attack, except the program explicitly
announces the failure position instead of you measuring time. The strings
shortcut makes it unnecessary here.


The vulnerability
-----------------
1. Hardcoded secret in the binary (decisive):
   The expected token is compiled in as plaintext and the binary is readable by
   the da5id group, so `strings` recovers it instantly. Secrets must never be
   embedded in shipped binaries.
2. Information-leaking validation (the oracle):
   Reporting WHERE a token first diverges ("rejected at byte N", plus the
   fingerprint) turns a secret check into a byte-by-byte guessing game - the
   same class of flaw as a non-constant-time compare. A validator should return
   a single pass/fail with no positional detail.

Lesson: it fits the README exactly - the secret was visible to anyone who
looked inside. Reach for `strings`/`file` on any unknown binary before assuming
you must defeat its logic.

Flag : s19q3m3u4toaequegh8ahpicel   (becomes the level10 password)