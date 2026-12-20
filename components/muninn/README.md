# Muninn v1.9.0

The existing `muninn` Deployment runs one Vault with Obsidian Sync and WebDAV.
Its `Recreate` strategy keeps the old and new writers from running together.
The `muninn` Service routes MCP traffic to the API pods on port 8000.
Update WebDAV clients from `muninn:8080` to `muninn-vault:8080`.
The Vault also accepts internal gRPC traffic on port 8443.

## Before applying

1. Keep the existing ignored `muninn.env`, `channels.json` and `tokens.json`.
   Create `components/muninn/rpc.env` locally with two distinct random values
   named `MUNINN_RPC_API_TOKEN` and `MUNINN_RPC_SEARCH_TOKEN`. Generate each
   value separately with `openssl rand -hex 32`. Keep this file out of Git.
2. Confirm cert-manager is running in the cluster. The private CA and role
   certificates use the `default` namespace and the `cluster.local` DNS suffix.
   Allow internal TCP 8443 between the three roles.
3. Back up the vault and Sync state. The existing `obsidian` and
   `obsidian-config` CephFS claims stay in place. The old `muninn-index`
   claim remains available for rollback. Each Search pod needs a new 16 GiB
   RBD claim plus local space for the active and staging copies under `/tmp`.
4. Render the repository root with Kustomize and run the server-side dry run.
   Treat rendered Secrets as sensitive. Schedule a maintenance window for
   the first cutover while Vault restarts and Search builds its first index.

## Verify the rollout

Check that the three role certificates are Ready. Expect one Vault, two API
pods and three Search pods. API readiness alone does not check the backends.
Check the `muninn` and `muninn-vault` EndpointSlices, then read an existing
note and verify a known search result through the usual authenticated client.
Check WebDAV separately. Only Vault should mount the Obsidian claims.

Vault chooses a publisher from the three Search addresses. When scaling Search,
update both the StatefulSet replica count and the peer list in `kustomization.yaml`.
Keep a ready reader online during subsequent rollouts. Restart each workload
after certificate renewal because Muninn loads its certificates at startup.

## Roll back

Scale Deployment `muninn-api` and StatefulSet `muninn-search` to zero.
Then scale Deployment `muninn` to zero and wait for its pod to terminate
so that only one process writes to the vault. Restore the previous revision's
standalone Deployment, Service and generated configuration. Keep all PVCs.
Point WebDAV clients back to `muninn:8080`.
Applying the old manifests alone will leave the new workloads running.
