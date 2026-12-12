# Installation

## 1. Prepare the server

- A fresh **Ubuntu Server 22.04 or 24.04**, with a static IP.
- Time zone set to your local one: `sudo timedatectl set-timezone Europe/London`. Alerts and the out-of-hours window use it.
- Outbound HTTPS to `repo.mongodb.org`, `packages.graylog2.org`, `apt.grafana.com` and `github.com`.

## 2. Prepare the archive share

Every log is written to `ARCHIVE_DIR` (default `/mnt/syslogs`) as
`<host>/<YYYY-MM-DD>.log`. It **must** be a mounted share or a separate disk.
If the mount drops, rsyslog would otherwise fill the root disk, which is why
an hourly job re-mounts it.

NFS, letting the installer add it:

```bash
# in /etc/nirikshak/nirikshak.conf (or the file you pass with --config)
ARCHIVE_NFS=nas.example.local:/export/syslogs
```

CIFS/SMB, done by hand:

```bash
sudo mkdir -p /mnt/syslogs
sudo install -m 600 /dev/null /root/.smb-syslog
printf 'username=syslog\npassword=...\ndomain=CORP\n' | sudo tee /root/.smb-syslog >/dev/null
echo '//nas.example.local/syslogs /mnt/syslogs cifs credentials=/root/.smb-syslog,vers=3.0,uid=0,gid=0,file_mode=0640,dir_mode=0750,_netdev 0 0' | sudo tee -a /etc/fstab
sudo mount /mnt/syslogs
```

The web tools run as the `nirikshak` user and need read access to the archive. With
CIFS, use `file_mode=0644,dir_mode=0755` or add `gid=` for a group that `nirikshak`
belongs to.

## 3. Run the installer

```bash
git clone https://github.com/venkatasaimanduva94/nirikshak.git
cd nirikshak
sudo ./install.sh
```

The first run copies `config/nirikshak.conf.example` to
`/etc/nirikshak/nirikshak.conf` (mode 600) and asks for the main settings.
All other settings are described in [configuration.md](configuration.md).

### Graylog preflight (first start only)

Graylog 7 starts with a one-page "preflight" wizard that creates the
certificate authority for its data node. The installer prints the URL and the
temporary login (they are also in `/var/log/graylog-server/server.log`) and
waits. In the browser:

1. Log in with the temporary credentials.
2. Create the certificate authority, keeping the defaults.
3. Provision the data node certificate.
4. Click **Resume startup**.

Press Enter in the installer. It then applies the preset: inputs, pipeline,
alerts, dashboards, retention and the disk guard.

## 4. Unattended install

```bash
sudo GL_PASS='a-long-admin-password' ./install.sh --config site.conf --yes
```

With `--yes`, the installer stops after the packages if the preflight is still
pending. Finish the preflight in the browser, then run:

```bash
sudo -E GL_PASS='...' nirikshak-graylog-preset
sudo -E nirikshak-grafana-setup
```

## 5. Upgrading

```bash
cd nirikshak && git pull
sudo ./install.sh
```

Scripts and units are replaced only when they changed. Your settings, secrets,
Graylog data and the archive are kept. The preset updates its own alerts, rules and dashboards in place, so
links and IDs stay the same.

## 6. Moving the Graylog index to the NAS (optional)

By default the search index lives on local disk at `/srv/opensearch`. To keep
**everything** on the NAS, set `NAS_HOST` and `NAS_NFS_SHARE`, then run:

```bash
sudo nirikshak-move-to-nas
```

It copies the index while Graylog runs, stops the data node only for the final
catch-up, mounts the NFS share with `hard` mounts, and makes the data node wait
for that mount at boot. OpenSearch on NFS is not officially supported by
Graylog. It works with `hard,proto=tcp` and a NAS export without root squash,
but a NAS outage freezes searches until the NAS is back.
