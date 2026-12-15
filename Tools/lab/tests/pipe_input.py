# SPDX-License-Identifier: MIT
"""subprocess.run with its input written to a temporary file, never to a pipe (DEC-229).

While the host cannot grow pipe buffers, a pipe holds 16 KB, yet select still reports it writable against the 64 KB
maximum. A select-driven communicate() then blocks for good in write() once the child stalls on its own full output
pipe, and its timeout never fires (rc12 gate runs 4 and 7). A file has no such limit; the output pipes are only read,
and read readiness is exact. Same arguments and result as subprocess.run."""
import subprocess
import tempfile


def run(args, *, input=None, **kwargs):
    if input is None:
        return subprocess.run(args, **kwargs)
    if isinstance(input, str):
        input = input.encode(kwargs.get("encoding") or "utf-8", kwargs.get("errors") or "strict")
    with tempfile.TemporaryFile() as source:
        source.write(input)
        source.seek(0)
        return subprocess.run(args, stdin=source, **kwargs)
