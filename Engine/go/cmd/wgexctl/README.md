# wgexctl

On Linux, `wgexctl status`, `wgexctl connect PROFILE_ID` and `wgexctl disconnect` send one request to the local service and print the JSON reply. A daemon refusal or transport failure exits non-zero. Options preceding the command select the socket directory, socket name and expected service group; defaults are `/run/wgex`, `daemon.sock` and `wgex`. The socket directory's parent must be trusted and root-controlled, as required by the IPC dialler. The dialler validates the directory and socket and authenticates the connected server's UID before sending a request. Other platforms currently return an unsupported transport error.

The daemon composition is a separate work item; its socket name and group must agree with these defaults or be supplied as options. Connect requires a profile already registered with the service; this command does not send secrets.
