# Moving to a Synology NAS (Virtual Machine Manager)

This guide moves Good Morning Breach from a MacBook to an Ubuntu Server VM in Synology Virtual Machine Manager (VMM). Commands were checked against this repository's code and README, but **nothing here has been run on real Synology hardware**. Treat VMM screens and DSM menu names as approximate.

## Read first: how you reach the app

The Ubuntu VM runs the application and all jobs; the Mac is only a browser/build machine. Direct trusted-home-LAN HTTPS is supported with **no SSH or VPN tunnel**. This guide uses `10.0.0.5` for the VM, port `8443`, and the optional name `gmb2027.local`. Substitute your VM's actual reserved private IP throughout.

The application still defaults to loopback for existing installations. To enable direct access, explicitly configure `GB_LISTEN_ADDR=10.0.0.5:8443` and `GB_BASE_URL=https://10.0.0.5:8443`, install a matching private-CA certificate, and restrict inbound HTTPS to the trusted LAN subnet (steps 6 to 9). Password-reset links use `GB_BASE_URL`, not `localhost` or a browser-supplied Host header. Wildcard/public listeners and public DNS names are rejected. Do not expose this personal service to the internet.

Alerts do not need a browser: the scheduler runs on the VM, so email and Slack work around the clock.

## 1. VMM prerequisites and sizing

- VMM runs only on supported x86-64 Synology models (Intel/AMD). ARM models do not support VMM. Check your model at synology.com's VMM package page. Install **Virtual Machine Manager** from DSM Package Center.
- Free RAM: 2 GB for the VM, plus DSM's own needs. Suggested VM: 2 vCPU, 2 GB RAM, 20 GB disk (thin provisioned, on a volume with a snapshot or backup schedule).
- Linux: **Ubuntu Server 24.04 LTS (amd64) ISO**. Upload it in VMM under Image, create the VM, and install with OpenSSH server enabled. Use a Btrfs volume; keep the VM on the default NAS network with a DHCP reservation (or static IP) so its address does not change.
- Under the VM's Autostart option, enable **Auto-start with the NAS** (VMM > Virtual Machine > Edit > General). Install `qemu-guest-agent` in the VM for clean shutdowns: `sudo apt install qemu-guest-agent`.
- If the NAS is ARM (no VMM), or you want a different CPU type, set `GOARCH=arm64` in step 3 on a VM of that type. Not verified.

## 2. Prepare the VM

```sh
sudo apt update && sudo apt full-upgrade -y
sudo timedatectl set-ntp true
sudo timedatectl set-timezone America/Los_Angeles   # your zone; check with: timedatectl
sudo adduser --system --group --home /var/lib/gmb --shell /usr/sbin/nologin gmb
```

Each user's alert time zone is stored per account and the scheduler uses it, so the VM clock only has to be correct (NTP on). Keep the NAS's own NTP enabled too (DSM Control Panel > Regional Options).

## 3. Build the Linux binaries (on the Mac)

The client is embedded in the server, so build it first.

```sh
npm ci --ignore-scripts && npm run build
mkdir -p dist-linux
for c in server migrate collect bootstrap smtptest; do
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist-linux/gb-$c ./cmd/$c
done
scp dist-linux/gb-* YOU@VM_IP:/tmp/
```

On the VM:

```sh
sudo install -o root -g root -m 0755 /tmp/gb-* /usr/local/bin/
rm /tmp/gb-*
```

Alternative: install Go 1.27.5 and Node 26 on the VM, clone the repo, and run the same commands. Cross-compiling keeps the VM small.

## 4. Install PostgreSQL 18

Ubuntu 24.04's own repository ships an older major, so use the PostgreSQL project's apt repository (PGDG):

```sh
sudo apt install -y postgresql-common
sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh
sudo apt install -y postgresql-18
sudo -u postgres psql -c 'SHOW listen_addresses;'   # must be localhost
```

SC-073: keep `listen_addresses = 'localhost'` and no `md5` or `trust` in `/etc/postgresql/18/main/pg_hba.conf` (the Ubuntu default uses `peer` for the socket and `scram-sha-256` for TCP).

Create the roles and database. The migrator and `bootstrap` run as an owner role (`gmb`, matched to the OS user by peer authentication). The server and collector run as the restricted `gb_app` role, which must exist before migration because migrations grant to it.

```sh
sudo -u postgres createuser gmb
sudo -u postgres createuser --login gb_app
sudo -u postgres createdb --owner=gmb good_morning_breach
sudo -u postgres psql -c '\password gb_app'      # choose a long random password
```

Store the `gb_app` password in the service user's PostgreSQL password file (never in a URL or environment variable):

```sh
sudo -u gmb install -d -m 0700 /var/lib/gmb
sudo -u gmb sh -c 'umask 077; printf "127.0.0.1:5432:good_morning_breach:gb_app:%s\n" "THE_PASSWORD" > /var/lib/gmb/.pgpass'
```

(Typing the password on the command line leaves it in shell history; use `read -s` and expand a variable if you prefer.)

The application accepts only a regular `0600` password file owned by the service user. With `HOME=/var/lib/gmb` in the unit, it reads `/var/lib/gmb/.pgpass`; `PGPASSFILE` can select another protected file. Do not set `PGPASSWORD`, `PGSSLPASSWORD`, `PGSERVICE`, or `PGSERVICEFILE`, or embed a password or service-file reference in `GB_DATABASE_URL`. Owner commands may still use local socket peer authentication without a password file.

Older binaries incorrectly reject credentials loaded from `.pgpass` with "database passwords must not be supplied in the connection string or environment". If `psql` works with the protected file but the application reports this error, install a rebuilt binary containing the password-file fix (section 3). Do not weaken PostgreSQL authentication or move the password into the environment to work around it.

## 5. Move the data from the Mac

On the Mac, stop the server and the collector, then dump (see README "Backup and restore"):

```sh
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.goodmorningbreach.collect.plist"
# stop the running server (Ctrl+C or kill its PID)
pg_dump --format=custom --host=127.0.0.1 --username=YOUR_DB_OWNER \
  --file=gmb-final.dump good_morning_breach
```

Copy three things to the VM (use `scp`; keep them off shared folders):

- `gmb-final.dump`
- the **data key**: `~/Library/Application Support/good-morning-breach/data-key` (losing it breaks every saved Slack webhook)
- the SMTP app-password file you pointed `GB_SMTP_PASSWORD_FILE` at

On the VM:

```sh
sudo install -d -o gmb -g gmb -m 0700 /var/lib/gmb/.config /var/lib/gmb/.config/good-morning-breach /etc/gmb
sudo install -o gmb -g gmb -m 0600 /tmp/data-key /var/lib/gmb/.config/good-morning-breach/data-key
sudo install -o gmb -g gmb -m 0600 /tmp/smtp-password /etc/gmb/smtp-password
sudo -u gmb pg_restore --exit-on-error --no-owner --dbname=good_morning_breach /tmp/gmb-final.dump
sudo -u gmb env GB_MIGRATION_DATABASE_URL='host=/var/run/postgresql dbname=good_morning_breach user=gmb' gb-migrate
shred -u /tmp/data-key /tmp/smtp-password /tmp/gmb-final.dump
```

Where the data key lives: Go's `os.UserConfigDir()` is `$HOME/.config` on Linux; with `HOME=/var/lib/gmb` that is the path above. The directory must be `0700` and the file `0600`, or the server refuses to start. `gb-migrate` applies only migrations not yet recorded in `schema_migrations`, so it does **not** recreate grants that a restore dropped (for example with `pg_restore --no-privileges`); it refuses a database newer than the binary. Do not restore with `--no-privileges` (`-x`). If you did, or the grants are missing for any reason, follow "Restoring `gb_app` privileges" below. (A fresh install instead: skip the dump and run `sudo -u gmb ... gb-bootstrap` after migrating.)

### Restoring `gb_app` privileges

Migrations run once. Recording a migration in `schema_migrations` does not re-run its `GRANT` statements, so a restore that skipped privileges leaves `gb_app` without access (symptom: `permission denied for table ...`). Never edit `schema_migrations` or replay old migrations to fix this.

The role `gb_app` must exist before `pg_restore` (step 4). Restore with privileges: keep `--no-owner`, omit `--no-privileges`/`-x`, and take the dump without `-x` too. If the data is already restored without ACLs, replay only the ACL entries from the same dump:

```sh
pg_restore --list /tmp/gmb-final.dump | grep -E '^[0-9]+; [0-9]+ [0-9]+ ACL ' > /tmp/acl.list
test -s /tmp/acl.list   # empty means the dump has no ACLs: take a new dump without -x
sudo -u gmb pg_restore --exit-on-error --no-owner --use-list=/tmp/acl.list --dbname=good_morning_breach /tmp/gmb-final.dump
rm /tmp/acl.list
```

Verify, and confirm `gb_app` is still least-privilege:

```sh
sudo -u gmb psql good_morning_breach -Atc "SELECT has_table_privilege('gb_app','stories','SELECT'), has_table_privilege('gb_app','stories','TRUNCATE'), has_table_privilege('gb_app','schema_migrations','INSERT')"
```

Expected: `t|f|f`. Run `\dp` for the full listing, then restart the services. If the dump has no ACLs, re-dump the source database without `-x` and restore into an empty database.

## 6. Private trusted TLS certificate

Use the existing operator-side `mkcert` installation and CA; do not download another tool or replace the CA during a routine update. This is a private home service, not a publicly trusted certificate. Issue a new **server** certificate covering the listening IP and the optional `.local` name. The CA private key must stay on the issuing machine, outside this repository, with mode `0600`; never copy it to the VM, iPad, or chat. Creating the certificate on the Mac does not run GMB there.

On the Mac (choose a new directory if this one already contains certificates):

```sh
umask 077
mkdir -p "$HOME/.config/gmb-tls/lan"
chmod 0700 "$HOME/.config/gmb-tls/lan"
mkcert -cert-file "$HOME/.config/gmb-tls/lan/gmb-lan.pem" \
  -key-file "$HOME/.config/gmb-tls/lan/gmb-lan-key.pem" \
  10.0.0.5 gmb2027.local localhost 127.0.0.1 ::1
chmod 0600 "$HOME/.config/gmb-tls/lan/gmb-lan-key.pem"
scp "$HOME/.config/gmb-tls/lan/gmb-lan.pem" \
  "$HOME/.config/gmb-tls/lan/gmb-lan-key.pem" YOU@VM_IP:~/
```

On the VM:

```sh
sudo install -d -o gmb -g gmb -m 0700 /etc/gmb/tls
sudo install -o gmb -g gmb -m 0600 ~/gmb-lan-key.pem /etc/gmb/tls/gmb-lan-key.pem
sudo install -o gmb -g gmb -m 0644 ~/gmb-lan.pem /etc/gmb/tls/gmb-lan.pem
rm -- ~/gmb-lan-key.pem ~/gmb-lan.pem
```

Startup rejects expired/not-yet-valid certificates, CA certificates used as server certificates, client-only certificates, wildcard/public SANs, missing listener-IP or canonical-hostname coverage, and keys not owned by the service user with mode `0600`. Only the validated keypair is served; restart after renewal. Reserve the VM IP in DHCP so a renewal is not unexpectedly needed after an address change.

**Trust on browser devices:** the Mac should already trust the existing issuing CA. For another Mac or an iPad, transfer only the public `rootCA.pem` from the directory printed by `mkcert -CAROOT`, through an owner-controlled channel such as AirDrop. Verify it is the CA you issued before trusting it. On iPadOS, install the downloaded profile in Settings, then enable it under Settings > General > About > Certificate Trust Settings. On another Mac, import the public CA into Keychain Access and explicitly trust it for SSL. Never transfer `rootCA-key.pem`, and never click through a browser certificate warning. Firefox may require its own CA trust configuration. [mkcert's official instructions](https://github.com/FiloSottile/mkcert#mobile-devices) cover these steps.

## 7. Configuration file and systemd units

`/etc/gmb/server.env` (mode `0600`, owner `gmb`) holds non-secret settings only. Copy the SMTP values from the Mac's environment. No secret goes here: the SMTP password is read from the file and the DB password from `.pgpass`.

```sh
sudo sh -c 'umask 077; cat > /etc/gmb/server.env' <<'EOT'
GB_LISTEN_ADDR=10.0.0.5:8443
GB_BASE_URL=https://10.0.0.5:8443
GB_TLS_CERT_FILE=/etc/gmb/tls/gmb-lan.pem
GB_TLS_KEY_FILE=/etc/gmb/tls/gmb-lan-key.pem
GB_SMTP_HOST=smtp.gmail.com
GB_SMTP_PORT=587
GB_SMTP_TLS=starttls
GB_SMTP_USERNAME=sender@gmail.com
GB_SMTP_PASSWORD_FILE=/etc/gmb/smtp-password
EOT
sudo chown gmb:gmb /etc/gmb/server.env
```

For an **existing installation**, use `sudoedit /etc/gmb/server.env` to add or replace only those four network/TLS settings. Preserve the existing SMTP and other settings; do not overwrite the whole file with the example. Install the updated binary before enabling LAN settings, since old binaries ignore them. No database migration is needed for LAN access.

Use a sender that differs from the account's sign-in (recipient) address: iCloud silently dropped mail sent from an iCloud address to itself, while Gmail (an App Password, which needs 2-Step Verification) delivered to iCloud correctly. Create the password file without leaving it in shell history or chat:

```sh
sudo sh -c 'umask 077; read -rs -p "App password: " p; printf "%s" "$p" > /etc/gmb/smtp-password'
sudo chown gmb:gmb /etc/gmb/smtp-password
```

If an app password was ever exposed, revoke it in your Google Account (Security > App passwords) and create another. The systemd `EnvironmentFile` below keeps these settings across reboots and new terminals (shell exports do not persist, and email silently stays off without them). Placeholders above are not real addresses. `GB_SMTP_TLS` accepts `starttls` or `implicit`. The default database URL (`127.0.0.1`, role `gb_app`) is already correct, so `GB_DATABASE_URL` is not needed.

`/etc/systemd/system/gmb-server.service`:

```ini
[Unit]
Description=Good Morning Breach server
After=network-online.target postgresql.service
Wants=network-online.target
Requires=postgresql.service

[Service]
User=gmb
Group=gmb
Environment=HOME=/var/lib/gmb
EnvironmentFile=/etc/gmb/server.env
ExecStart=/usr/local/bin/gb-server
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/gmb
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

**Optional:** `/etc/systemd/system/gmb-collect.service` and `.timer` (the hourly one-shot, equivalent to the macOS LaunchAgent). Skip them if you like: `gmb-server.service` alone is sufficient, because the server collects on its own built-in scheduler (at startup and while running, honoring each source's poll interval). If you install both, they share a database advisory lock. Only `gmb-server.service` is guaranteed to exist; other steps mention the timer only "if installed".

```ini
# gmb-collect.service
[Unit]
Description=Good Morning Breach one-shot collection
After=postgresql.service

[Service]
Type=oneshot
User=gmb
Environment=HOME=/var/lib/gmb
ExecStart=/usr/local/bin/gb-collect
```

```ini
# gmb-collect.timer
[Unit]
Description=Hourly collection

[Timer]
OnBootSec=2min
OnUnitActiveSec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and check:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now gmb-server.service
sudo systemctl enable --now gmb-collect.timer   # only if you created the optional collect units
systemctl status gmb-server --no-pager
journalctl -u gmb-server -n 30 --no-pager
sudo -u gmb env $(sudo cat /etc/gmb/server.env | xargs) gb-smtptest -verify-only   # checks SMTP login; use -to recipient@example.org to send a test
```

`ProtectHome=true` keeps the unit from reading real home directories; `/var/lib/gmb` (with the data key, logs, and `.pgpass`) stays writable. If the server fails to start under these hardening options, loosen them one at a time and note it; this was not tested here.

## 8. Firewall (LAN only)

Before changing a remotely managed firewall, keep the current SSH session open, inspect existing rules, and allow management SSH from the trusted subnet first. Determine the **actual** LAN subnet with `ip -o -4 addr show` and your router settings; do not guess `/24` from the IP address. This example assumes that you have confirmed `10.0.0.0/24`. Adapt both rules if your network differs.

```sh
sudo ufw status verbose
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 10.0.0.0/24 to any port 22 proto tcp
sudo ufw allow from 10.0.0.0/24 to 10.0.0.5 port 8443 proto tcp
sudo ufw enable
```

Audit and remove any pre-existing broad allow rule for port 8443; adding a subnet rule does not narrow an earlier `allow 8443` rule. Do not port-forward anything on your router to the VM. Also review the Synology firewall (DSM Control Panel > Security). PostgreSQL stays on loopback; never open port 5432 to the LAN.

## 9. Open GMB directly, without a tunnel

```sh
# on the VM after installing the binary, certificate, and configuration
sudo systemctl restart gmb-server.service
systemctl is-active gmb-server.service
sudo ss -ltnp 'sport = :8443'
sudo journalctl -u gmb-server.service -n 20 --no-pager -o cat
```

The listener must show `10.0.0.5:8443`, not `0.0.0.0`, `[::]`, or `127.0.0.1`. On a trusted-CA browser device connected to the home LAN, open **https://10.0.0.5:8443**. Sign in with an admin account to see administrator controls; there is no separate admin URL. Confirm sign-in, sign-out, and a password-reset link on this origin. The Mac GMB server stays disabled.

The certificate also covers **https://gmb2027.local:8443**, but a certificate does **not** create name resolution. The optional name must already resolve to `10.0.0.5` through your home network's mDNS setup. Verify it from the client before using it. Do not rename the Ubuntu machine or install a name-resolution service just to use the IP address. Until name resolution is confirmed, leave the canonical `GB_BASE_URL` as the IP so password-reset links work. Once the name works on every browser device, you may change the base URL to `https://gmb2027.local:8443` and restart; both the IP and hostname are covered by the certificate. Cookies are host-only, so changing between IP and hostname requires signing in again.

If connection is refused, check the service/listener first. If it times out, check LAN routing and firewall rules. A certificate warning means the issuing CA is not trusted on that device, the name/IP does not match, or the certificate is invalid; fix the cause instead of bypassing verification.

## 10. Backups and restore test

**Optional automation.** The `gmb-backup.service` and `.timer` below are not required and may not exist on your VM. Nothing else in this guide depends on them; the Upgrading steps take their own backup with `pg_dump`. To dump manually or from your own cron job, use the README "Backup and restore" recipe. To automate on the VM, a daily dump by the `gmb` user (peer authentication, no password):

```sh
sudo install -d -o gmb -g gmb -m 0700 /var/backups/gmb
sudo tee /etc/systemd/system/gmb-backup.service <<'EOT'
[Unit]
Description=Good Morning Breach database dump

[Service]
Type=oneshot
User=gmb
UMask=0077
ExecStart=/bin/sh -c 'pg_dump --format=custom --file=/var/backups/gmb/gmb-$(date +%%F).dump good_morning_breach && ls -1t /var/backups/gmb/gmb-*.dump | tail -n +15 | xargs -r rm -f'
EOT
sudo tee /etc/systemd/system/gmb-backup.timer <<'EOT'
[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true

[Install]
WantedBy=timers.target
EOT
sudo systemctl daemon-reload && sudo systemctl enable --now gmb-backup.timer
sudo systemctl start gmb-backup.service && ls -l /var/backups/gmb
```

Also back up `/var/lib/gmb/.config/good-morning-breach/data-key` and `/etc/gmb/smtp-password` somewhere separate and encrypted (a password manager), and copy the dumps off the VM: use a Hyper Backup task or snapshot of the VM volume in DSM, or `rsync` the dump directory to another host. **Restore test** (do it once now, then monthly), never over the live database:

```sh
sudo -u gmb createdb good_morning_breach_restore
sudo -u gmb pg_restore --exit-on-error --no-owner --dbname=good_morning_breach_restore /var/backups/gmb/gmb-YYYY-MM-DD.dump
sudo -u gmb psql good_morning_breach_restore -c 'SELECT count(*) FROM stories; SELECT max(version) FROM schema_migrations;'
sudo -u gmb dropdb good_morning_breach_restore
```

### Upgrading

Take a backup that does not depend on any systemd unit, and stop if it fails. Run as your own login user (the dump lands in your home directory, mode `0600`); `set -e` in a subshell means a failed `pg_dump` aborts before the migration:

```sh
( set -e
  umask 077
  mkdir -p "$HOME/gmb-backups"
  sudo -u gmb pg_dump --format=custom good_morning_breach > "$HOME/gmb-backups/gmb-pre-migrate-$(date +%F-%H%M).dump"
  test -s "$(ls -1t "$HOME"/gmb-backups/gmb-pre-migrate-*.dump | head -n 1)"
  sudo install -o root -g root -m 0755 /tmp/gb-* /usr/local/bin/   # new binaries copied to /tmp (step 3)
  sudo -u gmb env GB_MIGRATION_DATABASE_URL='host=/var/run/postgresql dbname=good_morning_breach user=gmb' gb-migrate
  sudo systemctl restart gmb-server.service
)
```

Then verify:

```sh
systemctl is-active gmb-server.service
sudo -u gmb psql good_morning_breach -c 'SELECT max(version) FROM schema_migrations;'
journalctl -u gmb-server -n 50 --no-pager
```

The version should match the newest migration in the release, and the journal should show a clean start and a collection check. The server collects by itself; if you installed the optional collect timer, `systemctl list-timers gmb-collect.timer` should also show it. Copy the dump off the VM and keep the data key and SMTP password backups separate (above).

## 11. Cutover checklist

1. Mac: server stopped, collection LaunchAgent unloaded (step 5), so two machines never send duplicate alerts. Do not restart either on the Mac afterwards.
2. VM: database restored, `gb-migrate` run, data key and SMTP password in place with the right modes (steps 5 and 7).
3. `systemctl status gmb-server --no-pager` (and `gmb-collect.timer` if you installed it); `journalctl -u gmb-server` shows a clean start and a collection check; `SELECT max(version) FROM schema_migrations;` matches the release.
4. Open the direct HTTPS address from a trusted home-LAN device (step 9), with no tunnel, and sign in; confirm stories, users, alert settings, and password-reset links work.
5. Admin source-health panel: sources collecting. To force a collection, run `sudo -u gmb env $(sudo cat /etc/gmb/server.env | xargs) gb-collect` (or `sudo systemctl start gmb-collect.service` if you installed the optional unit).
6. Email: trigger a password reset to your own account, or set your alert time a few minutes ahead, and confirm the email arrives with the embedded logo.
7. Slack: in Alert settings, replace nothing; re-save your own webhook to send a test message, and confirm the next alert reaches Slack (a failing decrypt means the data key was not copied correctly). Check the Slack alert shows the logo: it loads from `raw.githubusercontent.com` (`alerting.SlackLogoURL`), which works only while the repository is public and the file is on `main`.
8. Reboot the VM and then the NAS; confirm VMM auto-starts the VM and the services return without action.
9. Confirm the next 07:00 alert arrives on time.

## 12. Rollback

Until you are confident, keep the Mac's database untouched (the dump is read-only). To roll back: `sudo systemctl disable --now gmb-server.service` on the VM (plus `gmb-collect.timer` if you installed it), then on the Mac reload the LaunchAgent (`scripts/install-macos-collection-agent.sh`) and start the server. Alerts sent from the VM during the trial are not recorded on the Mac, so users may receive one repeated alert. If you want to keep VM changes, take a new dump on the VM and restore it on the Mac as in README "Backup and restore".

## Not verified

VMM/DSM menu paths, Autostart wording, the hardened systemd options, and everything on real Synology hardware. Checked only against the repository's code and README.
