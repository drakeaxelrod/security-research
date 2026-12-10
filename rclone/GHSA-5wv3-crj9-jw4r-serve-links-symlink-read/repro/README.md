# Reproduction

Run this only on servers you own. The scripts create symlinks in the served directories, and the restic one creates and then deletes a small file in the other user's repository.

## Lab

`compose.yaml` starts two servers from the official `rclone/rclone:1.76.0` image, on loopback only:

| Server | Address | Started as |
| --- | --- | --- |
| restic | `http://127.0.0.1:8094` | `serve restic --links --private-repos`, users `alice` and `bob` from `htpasswd` |
| webdav | `http://127.0.0.1:8095` | `serve webdav --links`, user `alice` |

The passwords are lab values: `alicepw` and `bobpw`. `htpasswd` holds their hashes.

```bash
docker compose up -d
./setup.sh
```

`setup.sh` creates bob's repository and writes a marker into `/bob/config`, so there is something of bob's for alice to reach.

## Run

```bash
./poc-restic.sh
./poc-webdav.sh
```

Both need only `bash` and `curl`, and use only alice's login. Each step prints what to expect.

- `poc-restic.sh`: alice is refused `/bob/config` directly (403), plants `/alice/NAME.rclonelink` with the body `../bob`, then reads bob's config, writes and deletes a file in bob's `keys` folder, and finally reads `/etc/passwd` through a second link to `/`.
- `poc-webdav.sh`: creates a directory with `MKCOL`, replaces it with a link to `/etc` by uploading `NAME.rclonelink`, and reads `/etc/passwd` through it.

`poc-restic-output.txt` and `poc-webdav-output.txt` are the output of a run on this lab.

## Comparing with the fixed release

The compose file also defines the same two servers on `rclone/rclone:1.76.1`, on ports 8096 and 8097:

```bash
docker compose --profile fixed up -d
./setup.sh http://127.0.0.1:8096
BASE=http://127.0.0.1:8096 ./poc-restic.sh
BASE=http://127.0.0.1:8097 ./poc-webdav.sh
```

On 1.76.1, `serve restic` answers the link upload with 400 and the reads through it with 404. Steps 4 and 5 of the restic script still print 200: with no link in place, that path is an ordinary file inside alice's own repository. On `serve webdav` the upload is still accepted (201) and the read through it returns 404. `poc-restic-output-1.76.1.txt` and `poc-webdav-output-1.76.1.txt` are from our run.

## Clean up

```bash
docker compose --profile fixed down -v
```
