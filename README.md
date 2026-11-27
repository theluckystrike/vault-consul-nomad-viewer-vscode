# Vault, Consul & Nomad Viewer for VS Code

Inspect `*.nomad`, `*.nomad.hcl`, `vault.hcl`, `consul.hcl` and `policy.hcl` files in VS Code without running `nomad`, `vault`, `consul` or connecting to any cluster. HashiCorp HCL configs often accumulate `tls_disable = true`, `sudo` or wildcard (`*`) ACL capabilities, `disable_mlock = true`, `allow` default Consul ACL policies, unpinned `:latest` Docker images, or privileged Nomad tasks. This extension parses HashiCorp HCL statically in plain JavaScript with zero network or subprocess calls.

![Vault, Consul & Nomad Viewer showing Nomad job topology, Vault ACL capability matrix and Consul TLS hygiene audit](images/screenshot.png)

## What it opens

- `*.nomad` and `*.nomad.hcl` jobspecs (`job`, `group`, `task`, `driver`, `resources`, `network`, `service`, `connect`, `vault`, `constraint`).
- `vault.hcl` and `*vault*.hcl` server configs (`listener`, `storage`, `seal`, `telemetry`, `ui`, `disable_mlock`, `api_addr`).
- `policy.hcl` and `*policy*.hcl` Vault ACL policies (`path`, `capabilities`, `denied_parameters`, `allowed_parameters`).
- `consul.hcl` and `*consul*.hcl` agent and service configs (`acl`, `tls`, `connect`, `service`, `encrypt`, `verify_incoming`, `verify_outgoing`, `ports`).
- Any matching file via the Command Palette or Explorer context menu (Open in Vault, Consul & Nomad Viewer).
- Nothing to install, no HashiCorp CLI invoked, no cloud or network calls.

## The free part

- Cluster summary bar: shows format (`Nomad Job`, `Vault Server`, `Vault ACL Policy`, or `Consul Config`), line count, total entries, topology edges, ACL/service rules, hygiene checks, and static findings.
- Entries table: lists every job, group, task, listener, storage backend, ACL path, or Consul service with scope, summary, posture, and finding status.
- Topology view: maps Nomad `job -> group -> task -> service/driver` edges, Vault listener/storage wiring, and Consul Connect upstreams.
- ACL & Services view: summarizes Vault path capabilities (`create`, `read`, `update`, `delete`, `list`, `sudo`), Nomad services, and Consul Connect mesh settings side by side.
- Security Hygiene view: flags `tls_disable = true`, `disable_mlock = true`, wildcard `sudo` ACL paths, Consul `default_policy = "allow"`, unencrypted gossip, privileged Docker tasks, and unpinned `:latest` container images.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown ACL, TLS, Connect and workload hygiene audit for one file or a folder, compare two HashiCorp HCL files in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Production Nomad jobs, Vault policies and Consul configs span hundreds of nested HCL blocks, making it easy to miss a `tls_disable = 1` listener, a wildcard `sudo` path, or a privileged task driver. A local visual inspector puts the topology, ACL matrix and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-vault-consul-nomad-viewer/](https://vscode.zovo.one/extensions/zovo-vault-consul-nomad-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
