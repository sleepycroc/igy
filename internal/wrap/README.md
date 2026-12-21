# Interactive input in `igy run`

Bracketed paste is the primary signal. The wrapper owns mode 2004 on the
outer terminal. The assistant's mode requests determine whether it gets
paste markers around the masked text.

The fallback does not depend on terminal mode. A run of **8 or more
printable bytes** is scanned as one paste before delivery. The wrapper
keeps the whole run across reads until **5 ms of idle time** or a control
byte (including Enter, Escape or Delete). A read boundary is not a paste
boundary. Over-limit text is discarded through the end of the run.

The first printable byte could be the start of a split paste. Isolated
printable keys therefore get at most one 5 ms coalescing window, not a
wait for Enter or for eight bytes. Short runs bypass the masking engine.
Short multibyte IME commits crossing the byte threshold are scanned but
pass through unchanged when no replacement is needed. Control keys
delimit runs immediately; ambiguous opener prefixes use the separate
50 ms shortcut timeout.

This is a heuristic, not a guarantee for slow input. Short unmarked
values and fragments separated by longer pauses can look like typing.
Already delivered keystrokes cannot be retracted.
