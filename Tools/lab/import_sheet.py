# SPDX-License-Identifier: MIT
"""The import sheet's question about an added file, answered the same way by every lab driver that imports one.

After a file's tunnels are all added the sheet stays for Keep File or Move to Trash (Done when nothing is offered, the
same identifier; MacAppModel.offerTrashForAddedSources). While it is shown the window behind it takes no press and a
later file waits (deferWhileAwaitingChoice), so a driver answers it before its next step. A Paste, and a file with a
tunnel left unticked, asks nothing."""

KEEP_FILE = "wgex.importReview.keepFile"


def keep_file(shown, press, until, required=True):
    """Press Keep File and see the sheet go. `shown(identifier)` and `press(identifier)` are the driver's own;
    `until(probe)` polls the probe within the driver's bound and returns its first true value, else a false one.
    required: an import just added its file, so the question must come. Otherwise it is one an earlier run may have left:
    answered when shown, looked for once. Returns whether it was answered."""
    if not (until(lambda: shown(KEEP_FILE)) if required else shown(KEEP_FILE)):
        if required:
            raise RuntimeError(f"the import sheet did not ask about the added file ({KEEP_FILE})")
        return False
    press(KEEP_FILE)
    if not until(lambda: not shown(KEEP_FILE)):
        raise RuntimeError("the import sheet stayed open after Keep File")
    return True
