# Troubleshooting and uninstall

## The console does not start

**"refusing to bind a non loopback address"** — the address in
`HOMETOWER_ADDR` or `--addr` is not a loopback address. Use
`127.0.0.1:8080` or `[::1]:8080`. HomeTower refuses `0.0.0.0`, an empty
host and any routable address on purpose.

**"address already in use"** — another process holds the port. Pick another
loopback port:

    HOMETOWER_ADDR=127.0.0.1:9090 make demo

**"unknown mode"** — use `--mode demo` or `--mode local`.

**"discovery is disabled in demo mode"** — `-discovery` only exists in
local mode. A demo instance never probes a network. Local mode enables
automatic discovery by default; pass `-discovery=false` to start paused.

## The page shows the placeholder

The frontend bundle is not embedded in this binary. Run `make build`
and start the console again.

## The browser cannot call the API

- The console sends no CORS header on purpose. Use the console page itself, or
  call the API from the same origin with curl.
- Mutating requests need the `X-HomeTower-CSRF` header from
  `/api/session` and a JSON content type.
- A request with a non loopback `Host` or a cross origin `Origin`
  is refused with 403. This is what stops DNS rebinding.

## The keyring says demo mode only, or it is locked

That is expected on a headless machine, without a session bus, or while the
collection is locked. HomeTower does not fall back to plaintext credential
storage: in local mode every takeover action is refused with
`keyring_unavailable` or `keyring_locked` until a secure keyring is usable.
Unlock the keyring, or run the demo console.

## A probe fails

- **The device is unreachable** — the device is marked offline and keeps its
  binding and its credential. Nothing is dropped.
- **The address changed** — HomeTower drops the binding and returns the device to
  `pending_verify`. Probe and confirm again; trust is never carried over from
  the old address.

## A connection is refused with a host key mismatch

The remote presented a different host key than the one you confirmed. HomeTower
aborted the connection, kept the binding and returned both fingerprints.
Compare them with the device itself over a channel you trust. Only if you are
sure the new key is genuine, probe again and confirm explicitly.

## Verification fails after installing the key

- The public key line must be the exact line the guide shows, options
  included, in the `~/.ssh/authorized_keys` file of the restricted account.
- The account must accept the three fixed commands HomeTower runs.
- The device key is stored under `hometower:device:<id>`; if the keyring entry
  was removed, confirm the host key again to generate a new key.

## A revocation says remote cleanup pending

The device key may still be installed on the device. Local access is refused
and stays refused. Either bring the device back and use **retry remote
cleanup**, or remove the line by hand with the command the console shows and
then use **confirm manual removal**, which deletes the local credential and
records your note in the audit trail.

## make test fails

- **gofmt** — run `make fmt`.
- **privacy scan** — the message names the file and the pattern. Remove the
  address, the personal path, the key material or the username. The only
  allowed occurrence of the machine username is the Go module path.
- **doc link check** — the message names the file and the missing target.
- **web checks** — run `cd web && pnpm install --frozen-lockfile && pnpm run build`
  to see the full output.

## pnpm refuses to run a build script

pnpm blocks dependency build scripts unless they are listed. The console needs
only esbuild, which is allowed in `web/pnpm-workspace.yaml`.

## Uninstall

The demo mode installs nothing outside the repository.

    make clean       # remove bin/, web/dist and the embedded build output
    make distclean   # also remove web/node_modules

The local mode adds two things outside the repository:

1. **The ledger.** It lives in the directory you passed with `--data-dir`,
   otherwise in `$XDG_DATA_HOME/hometower`, otherwise in the default user data
   directory. Delete that directory to remove the device records, the leads,
   the audit events and the timestamped backups.
2. **The keyring entries.** Every device key is stored under the service
   `hometower` and the account `hometower:device:<id>`. Remove them with your
   keyring client, for example:

       secret-tool clear service hometower account hometower:device:<id>

Before you delete anything, make sure no device is still marked remote cleanup
pending: that state means a key may still be installed on the device, and
deleting the local record does not remove it.

Then delete the repository directory. There is no service to stop, no system
user and no scheduled task.

## Upgrade: back up before you upgrade

Every upgrade of the ledger writes a timestamped backup next to it, with mode
0600, before a single migration statement runs:

    hometower.db.20260101T120000Z.bak

Keep the backup of the version you are leaving until you are sure the new
version works for you.

### Rolling back is always a pair

There is no in-place downgrade. A rollback needs the old binary **and** the
backup that was taken before the upgrade:

1. Stop the console.
2. Put the backup back in place and keep the permissions tight:

       cp hometower.db.20260101T120000Z.bak hometower.db
       chmod 600 hometower.db

3. Start the old binary again. Starting the new binary would migrate the
   ledger forward again.

A ledger that was written by a newer build is refused on purpose. The error
names both schema versions, so you can tell which pair you need:

    store: the ledger is at schema version 6, this build understands 5

## Uninstall checklist

1. **Stop the processes.** There is no service and no scheduled task: stop
   `hometowerd` and any `hometower-mcp` adapter you started.
2. **Delete the binaries.** If you used a release archive, delete the
   extracted directory. If you built from source, run `make clean`, or
   `make distclean` to remove the frontend dependencies as well.
3. **Delete the data directory.** It is the directory you passed with
   `--data-dir`, otherwise `$XDG_DATA_HOME/hometower`, otherwise the default
   user data directory. Deleting it removes the device records, the leads,
   the audit events and every backup.
4. **Clear the system keyring.** Every device key is stored under the service
   `hometower` and the account `hometower:device:<id>`:

       secret-tool clear service hometower account hometower:device:<id>

   To list what is still there before you delete it:

       secret-tool search service hometower

5. **Clean the managed machines.** A device that was revoked while it was
   offline may still carry the device key. On that machine, remove the line
   whose comment is `hometower-device-<id>` from the `authorized_keys` file of
   the restricted account, and verify that it is gone:

       grep -c hometower-device- ~/.ssh/authorized_keys

   The console shows the exact removal command for every device before you
   delete the local records.

Before you delete anything, make sure no device is still marked **remote
cleanup pending**: that state means a key may still be installed on the
device, and deleting the local record does not remove it.

Nothing else is left behind: HomeTower creates no system user, no service, no
scheduled task and no file outside the directories named above.
