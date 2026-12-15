# OSTree fixtures

Built with ostree 2024.x from the Ubuntu 24.04 archive (WSL) over a tiny tree (`etc/acme-release` = "Acme OS 1.2\n",
`usr/bin/acme-tool` = a copy of /bin/true):

* `repo/`: `ostree --repo=repo init --mode=archive` then `ostree --repo=repo commit --branch=acme/stable -s "acme 1.2" rootfs`
  (archive repository: `.filez` objects). The commit's contents were listed with `ostree --repo=repo ls -R acme/stable`.
* `repo-bare/`: the same with `--mode=bare-user` (`.file` objects). Empty `tmp/`, `state/`, `extensions/` directories were removed.
