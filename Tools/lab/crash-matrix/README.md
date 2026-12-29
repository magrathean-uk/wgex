# Crash Matrix

Lab verdict drives rows M5.3-02, M5.3-03, CRASH-KILL-APP, CRASH-KILL-NO-APP, CRASH-TERM, CRASH-TOKEN and CRASH-PF-DISABLE.

The entries `CRASH-TOKEN` and `CRASH-PF-DISABLE` in the [row catalogue](../rows.json) each name an action, their checks and a detection window of at most seven seconds from the fault. In these two rows, `unknown` describes that window, not the result of the row:

- **Inside the window**, the daemon must report `unknown`, and filtering must be back before the seven seconds end. Leaks there are recorded and do not fail the row, and the verdict file marks the window itself `unknown` even when it met its expectation.
- **The final verdict** still needs every check of the row to be met, and no leak before the fault or after the window. A recovery that is late or missing fails the row.

This describes what the rows check, not that a live run has passed.
