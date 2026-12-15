# Linux service

Install `wgexd` at `/usr/libexec/wgex/wgexd` and the unit in the systemd unit directory as part of privileged setup. The daemon runs in the foreground. Its composition must call `service.RunUntilSignal`, returning from `Start` only after reconciliation and the initial status are complete; it must choose a stop timeout shorter than the unit's 30 seconds. `Stop` must handle partial startup and preserve a protective block if cleanup is uncertain. The runtime directory is for the local socket; setup must arrange the explicit client group and socket permissions when IPC is integrated. The state directory is private to the service.

The unit is a packaging contract; the executable and end-to-end activation are delivered by the later Linux composition task. Running without `NOTIFY_SOCKET` supports foreground tests. A configured but unreachable notification socket is an error.
