# Running your own Tessera server

This guide sets up a sync server for you and your friends with Docker. The server only ever stores encrypted notes: neither you nor anyone else with access to it can read their contents or file names.

## Before you start

You need:

- a machine that stays on (a small VPS or a home server, amd64 or arm64);
- Docker with the Compose plugin (`docker compose version` should work);
- `git`;
- permission to run `docker` (use `sudo`, or add your user to the `docker` group).

### Get the code

The repository is private, so the server needs its own key to clone it. A **deploy key** is an SSH key that can read this one repository and nothing else.

On the server:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/tessera_deploy -N "" -C tessera-server
cat ~/.ssh/tessera_deploy.pub
```

On GitHub, open the repository, then Settings, Deploy keys, Add deploy key. Paste the line you just printed and leave "Allow write access" **unticked**. (This needs admin rights on the repository. If you do not have them, send the line to the owner.)

Back on the server:

```sh
GIT_SSH_COMMAND="ssh -i ~/.ssh/tessera_deploy -o IdentitiesOnly=yes" \
  git clone git@github.com:tessera-notes/tessera-server.git
git -C tessera-server config core.sshCommand "ssh -i ~/.ssh/tessera_deploy -o IdentitiesOnly=yes"
cd tessera-server/deploy
cp .env.example .env
```

**Every command from here on runs in the `tessera-server/deploy` folder**, unless it says otherwise.

## Choose a recipe

| Recipe | Choose it if | You need |
|---|---|---|
| [(a) Caddy](#a-your-own-domain-with-caddy) | you have a domain and nothing else uses ports 80 and 443 | a DNS record pointing at the machine |
| [(b) Tailscale](#b-only-over-tailscale) | only people on your Tailscale network should reach it | a Tailscale account |
| [(c) Existing proxy](#c-behind-a-reverse-proxy-you-already-have) | the machine already runs Caddy, nginx or similar | a site in that proxy |

Set the choice in `.env` with the `COMPOSE_FILE` line, so that plain `docker compose` commands use it. The rest of `.env` is explained line by line in the file.

### (a) Your own domain, with Caddy

1. Create a DNS record (A, and AAAA if you have IPv6) for a name such as `sync.example.com` pointing at the machine.

   The recipe uses IPv4 only. An AAAA record needs IPv6 in Docker too, and the IPv6 addition in step 3: without them, all IPv6 visitors look like one address to the server and share one limit on failed logins, so one attacker could lock the others out. Docker 27 and newer (`docker version`) need no extra setup. On older versions, put this in `/etc/docker/daemon.json` (add to what is there) and run `sudo systemctl restart docker`, which also restarts your other containers:
   ```json
   {
     "ipv6": true,
     "fixed-cidr-v6": "fd00:d0c:1::/64",
     "ip6tables": true,
     "experimental": true
   }
   ```
   If you cannot enable it, leave out the AAAA record.
2. Open ports 80 and 443 in the firewall (and your provider's firewall, if it has one).
3. In `.env`:
   ```
   COMPOSE_FILE=compose.caddy.yml
   TESSERA_DOMAIN=sync.example.com
   ```
   With an AAAA record, and IPv6 enabled in Docker, add the IPv6 file instead (it needs Docker Compose 2.24 or newer):
   ```
   COMPOSE_FILE=compose.caddy.yml:compose.caddy-ipv6.yml
   ```
4. Start it:
   ```sh
   docker compose up -d --build
   ```

Caddy gets the certificate by itself. The server's address in the app is `https://sync.example.com`. If it does not answer, look at `docker compose logs caddy`: the usual causes are a DNS record that does not point here yet, or a closed port.

### (b) Only over Tailscale

Nothing is opened to the internet. Everyone who syncs needs Tailscale on their device.

1. In the Tailscale admin console, on the DNS page, turn on **MagicDNS** and **HTTPS Certificates**.
2. Under Settings, Keys, generate an **auth key**.
3. Keep the key in a file only you can read, `tailscale.env` in this folder:
   ```sh
   install -m 600 /dev/null tailscale.env
   nano tailscale.env
   ```
   and put this one line in it:
   ```
   TS_AUTHKEY=tskey-auth-...
   ```
   (To keep the file elsewhere, set `TS_AUTHKEY_FILE` in `.env` to its full path. The line can also go in `.env` itself; then run `chmod 600 .env`.) This needs Docker Compose 2.24 or newer. In `.env`:
   ```
   COMPOSE_FILE=compose.tailscale.yml
   ```
4. Start it:
   ```sh
   docker compose up -d --build
   ```
5. In the admin console, on the Machines page, find the new machine (`tessera`) and choose **Disable key expiry**, or it drops off your network after some months.
6. The key is not needed again, since the login is kept. You can delete `tailscale.env` and revoke the key in the admin console.

The server's address in the app is `https://tessera.<your-tailnet>.ts.net` (the Machines page shows the full name). The first request can take a little while, because the certificate is fetched then. For friends outside your tailnet, use **Share** on that machine. To check what Tailscale is doing: `docker compose logs tailscale`.

### (c) Behind a reverse proxy you already have

1. In `.env`:
   ```
   COMPOSE_FILE=compose.proxy.yml
   ```
   Set `TESSERA_PORT` too if 8484 is taken.
2. Start it, and check that it answers:
   ```sh
   docker compose up -d --build
   curl http://127.0.0.1:8484/api/v1/health
   ```
3. Add a site to your proxy that serves HTTPS and passes everything to `127.0.0.1:8484`, including WebSockets, except the paths that start with `/api/v1/admin/backup-`. Only the [backup container](#automatic-backups) uses those, and it reaches the server on its own Docker network, never through the proxy. The backup token protects them anyway; refusing them at the proxy keeps strangers from even trying to guess it.

**Caddy:**

```
sync.example.com {
	@backup path /api/v1/admin/backup-*
	respond @backup 404
	reverse_proxy 127.0.0.1:8484
}
```

**nginx** (with a certificate from, for example, certbot):

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name sync.example.com;
    ssl_certificate     /etc/letsencrypt/live/sync.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sync.example.com/privkey.pem;

    # The server enforces its own size limits.
    client_max_body_size 0;

    # Only the backup container uses these, and it never comes through here.
    location ^~ /api/v1/admin/backup- {
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:8484;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_request_buffering off;
        # The app keeps a quiet WebSocket open.
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
}
```

**If your proxy itself runs in Docker**, `127.0.0.1` inside it is not the machine. Let the server join the proxy's Docker network instead, with a second compose file. Find the network's name and range:

```sh
docker inspect <proxy-container> --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
docker network inspect <network> --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

Then create `compose.local.yml` in this folder, with your network's name (here `caddy`) and range (here `172.30.0.0/24`):

```yaml
services:
  server:
    environment:
      TESSERA_TRUSTED_PROXIES: 172.30.0.0/24
    networks:
      default: {}
      caddy:
        aliases:
          - tessera-server

networks:
  caddy:
    external: true
```

and use both files, in `.env`:

```
COMPOSE_FILE=compose.proxy.yml:compose.local.yml
```

Run `docker compose up -d`, and point the proxy at `tessera-server:8484`, for Caddy `reverse_proxy tessera-server:8484`, still refusing the backup paths as above. The name `tessera-server` is the server's own on that network, so it never reaches another project's container. `TESSERA_TRUSTED_PROXIES` here replaces the recipe's own list, so name the whole range, or only the proxy's address (`/32`) if it is fixed. Every container on that network can then report client addresses, so keep only proxies there. If the network has IPv6, add its IPv6 range to the list too (comma separated); if your proxy gets IPv6 visitors but its network has no IPv6, they all look like one address (see recipe (a)).

The server limits failed logins per client address. It only believes the address your proxy reports if the proxy is listed in `TESSERA_TRUSTED_PROXIES`. The recipes set this for you. If it is wrong, everyone shares one limit.

## First start: create the admin account

On its first start the server prints a one-time **setup code**:

```sh
docker compose logs server
```

Look for the line `Setup code: XXXX-XXXX-XXXX`.

Then, in the Tessera app, open Settings, Sync, choose **Create account**, enter your server's address, your email, a password and the setup code. This first account is the **admin**. Write down the 24 recovery words the app shows you.

Do this soon after starting the server, while you still have the log: the code is printed only once, and recreating the container (for example when upgrading) discards old logs. If you lose it **before any account exists**, the server is still empty, so you can start over by deleting the server's data volume (this deletes all server data, but keeps Caddy's certificates and the Tailscale login):

```sh
docker compose down
docker volume rm tessera_data
docker compose up -d
```

**Set up [automatic backups](#automatic-backups) before friends rely on the server.**

## Letting friends in

The sign-up mode decides who can create an account:

| Mode | Who can sign up |
|---|---|
| `open` (default) | anyone who can reach the server |
| `invite` | people with a sign-up code, or an invite to a vault |
| `closed` | nobody |

**If your server is on the internet, switch to `invite` once you have your account.** Either set `TESSERA_SIGNUP_MODE=invite` in `.env` and run `docker compose up -d`, or choose it in the app.

As admin, Settings, Sync has a **Server admin** section. There you can:

- set **Who can sign up**;
- press **New sign-up code** and **Copy**, then send the code to a friend. Each code works once and expires after 7 days. When they create an account, the app asks for it in the **Sign-up code** field;
- see each account's storage, set quotas, disable accounts and make other admins;
- press **Clean up now** to free space from old versions at once.

A setting chosen in the app wins over `.env`.

A friend who forgets their password uses **Forgot password?** on the log-in form, with their 24 recovery words. You cannot reset it for them.

### If the admin section is out of reach

These run on the server, and work while it is running:

```sh
docker compose exec -u 65532:65532 server tessera-server admin make-admin you@example.com
docker compose exec -u 65532:65532 server tessera-server admin reset-settings
```

The first makes an account an admin (and enables it if it was disabled). The second forgets the settings chosen in the app, so `.env` applies again.

The `-u 65532:65532` runs the command as the same user as the server. Keep it on every command here: a file created by another user, such as root, can stop the server from starting.

## Automatic backups

**Strongly recommended.** Your friends' notes are on this server, and a disk can die on any day. With this add-on, every night the server's data is encrypted and copied to **another machine you choose**, over SSH. It keeps 7 daily, 4 weekly and 6 monthly backups. Once a month it restores the latest one and checks it, and the app warns admins when backups fail or stop.

The other machine cannot read the backups: they are encrypted with a password that you keep.

You need:

- another machine that stays on, runs an SSH server (OpenSSH) and has room for the backups;
- a way for this server to reach it over SSH. With [Tailscale](https://tailscale.com), install it on **both machines themselves** and use the other machine's `100.x.y.z` address. The Tailscale container of recipe (b) is not enough for this;
- Docker Compose 2.40 or newer (`docker compose version`);
- free space on this server as large as its data plus the database once more, for the monthly check.

In the commands below, replace `100.64.0.10` with the other machine's address.

### 1. Prepare the other machine

Make a user for the backups and a folder it owns:

```sh
sudo useradd --create-home --shell /usr/sbin/nologin tessera-backup
sudo usermod -p '*' tessera-backup
sudo install -d -o tessera-backup -g tessera-backup -m 700 /srv/tessera-backups
```

(The second line allows logging in with a key while no password works.) If that machine's SSH settings list who may log in (`AllowUsers` or `AllowGroups`), add the user. If it uses **Tailscale SSH**, turn that off there (`sudo tailscale set --ssh=false`): it answers instead of OpenSSH and ignores the key you add below.

### 2. Make the key and the password

On the server, in the `deploy` folder:

```sh
mkdir -m 700 backup-secrets
ssh-keygen -t ed25519 -N "" -C tessera-backup -f backup-secrets/ssh_key
openssl rand -base64 32 > backup-secrets/password
cat backup-secrets/password
```

**Now copy that password somewhere else**, such as your password manager. If this server is lost, the password is lost with it, and **without it the backups cannot be read by anyone**, you included.

### 3. Let the key in, for file transfer only

Print the public key on the server:

```sh
cat backup-secrets/ssh_key.pub
```

On the other machine, put that line into the user's `authorized_keys`, with `restrict,command="internal-sftp" ` in front of it. Those words allow this key to transfer files and nothing else:

```sh
sudo install -d -o tessera-backup -g tessera-backup -m 700 /home/tessera-backup/.ssh
echo 'restrict,command="internal-sftp" ssh-ed25519 AAAA... tessera-backup' |
  sudo tee /home/tessera-backup/.ssh/authorized_keys
sudo chown tessera-backup:tessera-backup /home/tessera-backup/.ssh/authorized_keys
sudo chmod 600 /home/tessera-backup/.ssh/authorized_keys
```

### 4. Remember the other machine's host key

So that the server never sends backups to an impostor. On the server:

```sh
ssh-keyscan -t ed25519 100.64.0.10 > backup-secrets/known_hosts
ssh-keygen -lf backup-secrets/known_hosts
```

On the other machine, run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. The `SHA256:...` part must be the same on both.

If SSH listens on another port there, such as 2222, add `-p 2222` to `ssh-keyscan`, and write the address in step 6 as `sftp://tessera-backup@100.64.0.10:2222//srv/tessera-backups`.

### 5. Hand the files to the backup container

The container runs as user 65532, not as you:

```sh
docker run --rm -v "$PWD/backup-secrets:/s" alpine sh -c \
  'cd /s && chown 65532:65532 password ssh_key known_hosts && chmod 400 password ssh_key known_hosts'
```

From now on, reading or changing them takes `sudo`.

### 6. Switch it on

Make a token, a secret that the server and the backup container share:

```sh
openssl rand -hex 32
```

In `.env`, add `compose.backup.yml` to your recipe, then the settings:

```
COMPOSE_FILE=compose.caddy.yml:compose.backup.yml
TESSERA_BACKUP_TOKEN=<the token>
TESSERA_BACKUP_REPO=sftp:tessera-backup@100.64.0.10:/srv/tessera-backups
TZ=Europe/Berlin
```

`TZ` is your time zone, such as `America/New_York`; without it, times are UTC. Backups start at 03:30; set `TESSERA_BACKUP_TIME` for another time. Then:

```sh
chmod 600 .env
docker compose up -d --build
```

### 7. Try it now

Do not wait for the night:

```sh
docker compose run --rm backup --now
docker compose run --rm backup --drill-now
```

The first makes a backup and the second restores it and checks it. Each ends with `ok: true`. If one ends with `ok: false`, the lines above say why:

| Message | What to check |
|---|---|
| `Permission denied (publickey...)` | the `authorized_keys` line from step 3, and that the file and its folder belong to `tessera-backup` |
| `Host key verification failed` | `known_hosts` must name the same address as `TESSERA_BACKUP_REPO` (step 4) |
| `Connection refused` or `timed out` | the address, and that this server can reach the other machine |
| `not readable by user` | step 5 |
| `permission denied` while creating the repository | the folder from step 1 must belong to `tessera-backup` |

### Knowing that it keeps working

In the app, Settings, Sync, **Server admin** shows the last backup and the last restore check. It warns:

- **No automatic backups are set up**, if none has ever reported;
- **The last backup failed**;
- **The last restore check failed**;
- **No backup in 2 days**;
- **No restore check in over a month**, if the last restore check is more than 40 days old, or backups have run for 40 days without one.

Look there now and then. The details are in `docker compose logs backup`.

The restore check runs after the first backup of each month. A night missed because the server was off is made up when it starts again. A scheduled run that was interrupted, or failed for a reason that may pass (such as the other machine being unreachable), is tried once more an hour later. Otherwise the next try is the next night, or the next month for the check, so after fixing the cause run the commands of step 7.

### Good to know about these backups

- `docker compose run --rm backup restic snapshots` lists the backups. Any other `restic` command works the same way. It waits while a backup is running, and a backup waits for it.
- If the backups on the other machine are deleted, or its disk is replaced, the container reports a failure rather than quietly starting over. Once you know why, start again with `docker compose run --rm backup restic init`.
- Whoever controls this server can also delete its backups, because the SSH key can remove files. To protect against that, take filesystem snapshots of the folder on the other machine. restic's [rest-server](https://github.com/restic/rest-server) with `--append-only` is an advanced alternative that this container does not support as it is: removing old backups would be refused and reported as a failure.
- restic also supports cloud storage. This guide and its tests cover SSH only.
- To switch backups off, remove `compose.backup.yml` from `COMPOSE_FILE` and run `docker compose up -d --remove-orphans`. The admin section will warn that no backup has arrived.

## Backups by hand

Without the add-on above, or for an extra copy, for example before an upgrade. A backup has two parts: a copy of the **database**, and the **blobs** folder (your encrypted files). Take both, database first.

```sh
mkdir -p ~/tessera-backups/$(date +%F)
docker compose exec -u 65532:65532 server tessera-server backup /data/backup.db
docker compose cp server:/data/backup.db ~/tessera-backups/$(date +%F)/tessera.db
docker compose cp server:/data/blobs ~/tessera-backups/$(date +%F)/
docker run --rm -v tessera_data:/data alpine rm /data/backup.db
```

- The server can stay running.
- After `backup`, the server stops deleting old blobs for **one hour**. Copy the blobs folder within that hour, or the database copy may point at files that are gone.
- `backup` will not overwrite a file, so the last line removes the copy inside the server once you have it. If it says the file exists, run that line first.
- Until someone uploads a file there is no `blobs` folder, and the fourth line says so. That is fine.
- The database copy holds password hashes and a server secret. Keep backups private.
- Keep a copy on another machine. For large servers, a tool such as `restic` or `rsync` can copy the blobs straight from the volume (`docker volume inspect tessera_data` shows where it is) and only transfers what is new.

## Restoring a backup

Restoring puts the whole server back to the moment of the backup:

- accounts, **disabled flags and sign-up codes** come back as they were then. Accounts made since are gone, password changes are undone, and someone you disabled since is enabled again, so check the admin section afterwards;
- **everyone is signed out** and has to log in again;
- **everyone is asked to type their recovery words again**, because words made since the backup do not work on the restored server.

A restore brings back the server as it was at the backup. Anyone removed from a vault since then is a member again, and anyone who replaced their keys after losing a device is back on their old keys. Vault owners must remove those people again, and those users must replace their keys again.

### From an automatic backup

```sh
# 1. Stop the server and the backups.
docker compose stop server backup

# 2. List the backups. The newest is at the bottom.
docker compose run --rm --no-deps backup restic snapshots --host tessera --tag tessera

# 3. Fetch one: put its ID, from the first column, in place of 1a2b3c4d.
snapshot=1a2b3c4d
docker volume create tessera_restore
docker compose run --rm --no-deps -v tessera_restore:/restore backup \
  restic restore "$snapshot" --target /restore

# 4. Copy it into the server's volume, owned by the server's user.
docker run --rm -v tessera_data:/data -v tessera_restore:/restore:ro alpine sh -c '
  cp "$(ls /restore/data/backup/tessera-*.db | tail -n 1)" /data/restore.db &&
  mkdir -p /data/blobs &&
  if [ -d /restore/data/blobs ]; then cp -r /restore/data/blobs/. /data/blobs/; fi &&
  chown -R 65532:65532 /data'

# 5. Restore, as the server's user, with the server still stopped.
docker compose run --rm --no-deps -u 65532:65532 server restore /data/restore.db

# 6. Start everything again, and remove the fetched copy.
docker compose up -d
docker volume rm tessera_restore
```

**Which one to pick:** the newest from **before** the data was lost or damaged. A backup of an emptied server can be newer than the good ones; its size in the list is much smaller.

Then remove the files the restore left, as shown at the end of the next part.

#### On a new machine

If the old machine is lost, set the new one up **without starting anything** until the restore is done. A new, empty server would back itself up at night, and that empty backup would then be the newest.

1. [Get the code](#get-the-code) and fill in `.env` for your recipe, but skip every `docker compose up`.
2. Do steps 2 to 5 of [Automatic backups](#automatic-backups), with one difference in step 2: do **not** make a new password. Run these instead, and paste your saved password into the file:
   ```sh
   mkdir -m 700 backup-secrets
   ssh-keygen -t ed25519 -N "" -C tessera-backup -f backup-secrets/ssh_key
   install -m 600 /dev/null backup-secrets/password
   nano backup-secrets/password
   ```
   The key is new, so the line you add in step 3 replaces the old one.
3. Do only the `.env` part of step 6, and `chmod 600 .env`. Do **not** run `docker compose up -d`.
4. Build the containers without starting them:
   ```sh
   docker compose up --build --no-start
   ```
5. Run the restore commands above from their step 2. Their step 6 starts everything.

### From a backup made by hand

To restore the backup in `~/tessera-backups/2026-01-31`:

```sh
# 1. Stop the server.
docker compose stop server

# 2. Copy the backup into the server's volume, owned by the server's user.
docker run --rm -v tessera_data:/data -v ~/tessera-backups/2026-01-31:/backup:ro alpine sh -c '
  cp /backup/tessera.db /data/restore.db &&
  mkdir -p /data/blobs &&
  if [ -d /backup/blobs ]; then cp -r /backup/blobs/. /data/blobs/; fi &&
  chown -R 65532:65532 /data'

# 3. Restore, as the server's user, with the server still stopped.
docker compose run --rm --no-deps -u 65532:65532 server restore /data/restore.db

# 4. Start the server again.
docker compose up -d
```

The restore command ends by reminding you to restore the blobs folder. Step 2 already did.

The database from before the restore is kept as `/data/tessera.db.before-restore`, and another restore is refused while it exists. Once you are happy (or before restoring again), remove it:

```sh
docker run --rm -v tessera_data:/data alpine sh -c 'rm -f /data/tessera.db.before-restore* /data/restore.db'
```

**On a new machine**, set up as above, then run `docker compose up --build --no-start` to create the volume, and follow the steps from 2 of this part.

### What people see after a restore

Everyone logs in again. Sync settings then asks every user to type their recovery words again, so that each person checks they hold the words the restored server takes. Anyone who no longer has those words can make new ones there.

A device that had already synced changes newer than the backup then shows:

> This server was restored from a backup. Reconnect this vault in Sync settings to sync again. Nothing on this device has been changed.

Press **Reconnect**. This is needed once for **each vault on each device** that shows it. Reconnecting never overwrites local files: files the server lacks are uploaded, and files that differ are kept as conflict copies. A vault created after the backup shows "This vault is not on the server any more" and can be uploaded again as a new vault.

## Upgrading

Take a backup first: a newer version may change the database, and an older one cannot read it. Then:

```sh
git pull && docker compose up -d --build
```

If the build says the Go version is too old, run `docker compose build --pull` and try again.

The Tailscale image is pinned to one version in `compose.tailscale.yml`, so it changes only when that line does. `git pull` brings the newer version when the project moves to one.

## Good to know

- **Stopping:** `docker compose down` stops everything and keeps your data. Adding `-v` deletes all of it, including Caddy's certificates and the Tailscale login.
- **Switching recipes:** run `docker compose down`, change `COMPOSE_FILE`, then `docker compose up -d --build`. The server's data stays.
- **Is it up?** Open `https://your-address/api/v1/health` in a browser.
- **Metrics:** off by default. If you set `TESSERA_METRICS`, **never publish that port**: it has no password. Keep it on the Docker network or on a private interface.
- **Retention:** `TESSERA_RETENTION_DAYS` (default 30) is how long replaced file versions are kept, and `TESSERA_DELETED_RETENTION_DAYS` (default 90) how long a deleted note can still be restored. The second is never less than the first: the server does not start otherwise, and left unset it follows a first that is above 90. An admin can change both, and the admin's value then wins over the environment's. `TESSERA_RETENTION_SECONDS` is a test-only setting for automated tests that replaces both with seconds; the server warns when it is set. Never set it on a real server.
- **Network clash:** if Docker reports that the pool overlaps another network, set `TESSERA_NET` in `.env` to another unused range, such as `10.99.1`.
