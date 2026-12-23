# Interactive input in `igy run`

For saved values, rely on masking only in the exact stored spelling.
`igy add` and `igy import` refuse alternate spellings of the same entry
until broader support lands (#54).

Bracketed paste is the primary signal. The wrapper owns mode 2004 on the
outer terminal. The assistant's mode requests determine whether it gets
paste markers around the masked text.

The fallback does not depend on terminal mode. A run of **8 or more
printable bytes** is scanned as one paste before delivery. The wrapper
keeps the whole run across reads until **5 ms of idle time** or a control
byte (including Enter, Escape or Delete). A read boundary is not a paste
boundary. Over-limit text is discarded through the end of the run.
Unchanged bursts are forwarded byte-for-byte. Only a substitution can
add paste markers to unmarked input, and only if the child requested them.

The first printable byte could be the start of a split paste. Isolated
printable keys therefore get at most one 5 ms coalescing window, not a
wait for Enter or for eight bytes. Short runs bypass the masking engine.
Control keys delimit runs immediately. Terminal replies, mouse reports,
and escape keys pass through outside the text detector, across read splits.
After 50 ms of idle time, an incomplete report is treated as a shortcut.
Its bytes have already been delivered. A possible paste opener retains
its match only for a delayed `ESC[200~`. A mismatch starts fresh input,
including any matched bytes not already delivered. It cannot start a
terminal report using the earlier shortcut's Escape.

OSC, DCS, SOS, PM and APC strings bypass detection for at most 4,096
payload bytes, even without a terminator or an idle gap. After that the
next byte starts normal input again. Unmarked text arriving *inside* a
still-open report before either bound can be indistinguishable from report
data. This includes raw escape sequences inside unmarked clipboard
text, so bracketed paste remains the preferred input path.

This is a heuristic, not a guarantee for slow input. Short unmarked
values and fragments separated by longer pauses can look like typing.
Already delivered keystrokes cannot be retracted.

## Exit boundary

On child exit, the wrapper discards its buffered burst, any unfinished
bracketed payload, and any unsent opener bytes. It disables bracketed
paste and restores the original terminal settings before running the
exit hook. It does not wait for a missing marker or consume the shell's
next line. Bytes arriving after exit, even a late continuation of a paste,
belong to the shell and may be echoed by its line discipline.
