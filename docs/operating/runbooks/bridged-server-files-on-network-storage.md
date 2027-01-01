# Putting bridged-server files on network storage

Files a bridged MCP server's tool returns (a media render, say) are kept by the
gateway for the account whose call made them, then deleted. By default they sit
in the gateway's own `noo-data` state, which is the controller's local disk. A
render can be hundreds of MiB, so you may want them on a share instead. This
page is how, what the gateway needs from the share, and how to see that it works.
What the files are and who can fetch them:
[Files a bridged tool returns](../../channels/mcp-your-client.md#files-a-bridged-tool-returns).

## For people

Only the owning account's key can download a file; moving the bytes to a share
does not change that. Nothing here makes a link that works without a key.

## Set it

1. On the storage, make the directory the files will live in. It is the
   directory itself that the gateway is given; it makes one subdirectory per
   account inside it and nothing outside it.

   ```bash
   sudo mkdir -p /mnt/store/mcp-files
   ```

2. Let the gateway's user write to it. The gateway runs as uid `65532`, with the
   host group `NOO_HOST_GID` added (in the install's `.env`; `1000` when it is not
   there). Either owner works:

   ```bash
   sudo chown 65532:65532 /mnt/store/mcp-files && sudo chmod 700 /mnt/store/mcp-files
   # or, where the share does not let you chown: a group the gateway has
   # (your NOO_HOST_GID in place of 1000)
   sudo chgrp 1000 /mnt/store/mcp-files && sudo chmod 770 /mnt/store/mcp-files
   ```

   On an NFS export with root squash, make the directory on the file server with
   an owner or group the squashed user maps to. The gateway never calls
   `chown` or `chmod` on this directory or on anything above it; it only creates
   account directories (mode 0700) and files (mode 0600) inside it, and reads the
   mode back after each is made.

3. Signed in as an admin, give the path to the stack and restart the gateway:

   ```bash
   noo config set compose_env '{"MCP_FILES_DIR": "/mnt/store/mcp-files"}'
   noo stack restart gateway
   ```

   `noo stack start` mounts the directory into the gateway at `/mcp-files` and
   tells the gateway to use it. Unset the value (and restart) to go back to the
   gateway's own disk; files already made stay where they were and expire there.

Retention and limits are separate settings:
[`mcp_files`](../../reference/config.md#mcp_files--files-a-bridged-servers-tool-returns-gateway)
(retention 7 days by default, 1 GiB a file, 20 GiB an account).

## What the gateway needs from the share

- **Writable, and able to keep a mode.** Each file is made 0600 and each account
  directory 0700, and the gateway reads the mode back. A share that makes them
  group- or world-accessible (a mount option that forces modes, `nfs` with `all_squash`
  and a fixed mode, some SMB mounts) is refused: the file is not stored, nothing is
  kept, and the tool's result says `[file not stored: …]` with the reason.
- **Rename inside one directory.** A file is written under a temporary name and
  renamed in its own account directory, which is atomic on NFS.
- **Room.** The gateway checks its own limits, not the share's free space; a full
  share fails the transfer and the partial file is removed.

## See that it works

At start the gateway writes one line to its log, `mcp_files_storage`: where files
are kept, and whether the directory took a private test file. It is an
information line when it did and a warning, with the reason, when it did not. There
is no `noo cluster verify` row for it. After a restart, look for the line in the
gateway's log; a warning there means files from bridged servers are refused until
the directory is fixed.

## Cleanup

A sweep every five minutes deletes files past their retention, partial files older
than an hour, and an account directory left empty. Names the gateway did not make
are left alone, including the `.nfs*` entries NFS keeps for a file still open
somewhere; they go when the last reader lets go. Retention counts from the call,
and a file made before you shortened it keeps the retention it was made with.

## For agents

- Change only `compose_env.MCP_FILES_DIR` (and the `mcp_files` retention and limit keys). Never set `NOO_MCP_FILES_DIR` by hand: compose derives it.
- Never chown, chmod or delete under the storage directory yourself; the gateway owns what is in it, and the sweep removes it. Deleting an account directory by hand loses that account's files, which is allowed only to free space the operator asked you to free.
- Check, read-only: `noo cluster verify` has an `MCP file store` row: it reports whether the directory takes a private file, whether the gateway's uid owns it, how many account directories are not private, and how full the fullest account is against its limit. The `mcp_files_storage` line in the gateway's log after a restart names the reason (not writable, not private) too.
- A refused file is not an outage: the tool's result says `[file not stored: …]`. Fix the directory's owner, group or mode on the storage side, then restart the gateway.
