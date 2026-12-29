# Dedicated Bubblewrap runner setup

This guide prepares the operator-managed Linux runner required by the manual `sandbox-host-validation` workflow. It does not register a runner on your behalf and does not weaken AegisChain's fail-closed behavior.

## Security boundary

Use a dedicated, disposable Ubuntu 24.04 VM or equivalent Linux host. Do not use a personal workstation or a host containing production credentials, SSH agents, cloud tokens, wallets, private keys, seed phrases, customer datasets, or unrelated workloads.

The workflow is manual-only and checks out `main`. Never add `pull_request` triggers or route unreviewed branches to this runner. Limit runner-group access to this repository and trusted maintainers. Prefer GitHub's ephemeral runner mode so a runner accepts one job and unregisters afterward.

## Host prerequisites

- x86_64 Linux with a supported user-namespace implementation.
- Bubblewrap (`bwrap`) installed from the operating system's trusted package source.
- Unprivileged user namespaces enabled by the host administrator.
- A dedicated unprivileged runner service account.
- No privileged Docker socket, host secrets, writable sensitive mounts, or broad sudo access for the runner account.

Check the host:

```bash
uname -srvm
cat /etc/os-release
bwrap --version
sysctl kernel.unprivileged_userns_clone 2>/dev/null || true
sysctl user.max_user_namespaces
```

Some kernels do not expose `kernel.unprivileged_userns_clone`; an actual unprivileged preflight matters more than one sysctl.

Run this harmless preflight as the same unprivileged account that will run the Actions service:

```bash
bwrap --unshare-user --unshare-pid --unshare-net --die-with-parent \
  --ro-bind / / --proc /proc --dev /dev /usr/bin/true
```

A zero exit status is a basic host-capability check, not the AegisChain acceptance test. If it fails, investigate the host; do not weaken the sandbox or introduce an in-process fallback.

## Register the runner

1. Open repository **Settings → Actions → Runners**.
2. Choose **New self-hosted runner**, select Linux and x64, and follow GitHub's current instructions on the disposable host.
3. Use the short-lived registration token shown by GitHub only on that host. Never paste it into ChatGPT, an issue, a workflow file, or a committed script.
4. Add custom label `aegischain-bwrap`; retain the default `self-hosted`, `linux`, and `x64` labels.
5. Configure ephemeral mode if available and run the service under the dedicated unprivileged account.
6. Confirm all four labels are present:

```text
self-hosted, linux, x64, aegischain-bwrap
```

Do not expose this runner to public fork PRs or general-purpose CI jobs. The workflow requires the exact label set.

## Execute positive validation

1. Open **Actions → sandbox-host-validation**.
2. Select **Run workflow** on the default branch.
3. Confirm `aegis sandbox-doctor` reports `sandbox_status=available`, `network_isolated=true`, and `workspace_read_only=true`.
4. Confirm the specialist integration tests pass and download `positive-bubblewrap-host-evidence`.
5. Verify `SHA256SUMS.txt`; retain the workflow URL, source commit, host/kernel details, and artifact digest.

A passing run is evidence for that recorded host and commit only. It is not a VM, kernel-integrity, or general hostile-code escape guarantee.

## After the run

Destroy the disposable VM or remove the runner registration and wipe its workspace. Keep only the checksummed evidence and minimal run metadata. If preflight or an isolation assertion fails, keep the release gate open and investigate.
