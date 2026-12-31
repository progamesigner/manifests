# Kubernetes Manifests

These are the manifests for one personal Kubernetes cluster, written as plain
YAML and assembled with [kustomize](https://kustomize.io). The whole tree only
fits the cluster it was written for, but each application is a separate kustomize
component, so you can read how one is set up or pull a single one into your own
cluster.

## How it is organized

The root `kustomization.yaml` builds five trees:

| Tree | Namespace | What is in it |
|---|---|---|
| `kubernetes/` | `kube-system` | What the cluster itself needs: networking, DNS, storage drivers, certificates, ingress |
| `services/` | `default` | Databases and other services that several applications share |
| `components/` | `default` | Ready-made applications |
| `agents/` | `default` | The services the owner of the cluster wrote, together called Odin, and Bifrost, the gateway to the language models |
| `realms/` | one per directory | What needs a namespace of its own |

Each directory under a tree is a kustomize
[component](https://kubectl.docs.kubernetes.io/guides/config_management/components/),
except under `realms/`, where each one is a Kustomization of its own.
Files are named after what they hold: `controllers.yaml` has the Deployments,
StatefulSets and DaemonSets, `storages.yaml` the volume claims, `rbac.yaml` the
accounts and roles, and `policies.yaml` the disruption budgets and network
policies. Configuration files sit next to them and become ConfigMaps through
`configMapGenerator`.

Three things live outside the component directory, and you will miss them if
you only read that directory:

- Most Services, Ingresses and Certificates are in `services.yaml`,
  `ingresses.yaml` and `certificates.yaml` at the top of the tree.
- Image versions. A manifest names an image by a placeholder such as
  `apprise/apprise:latest`, and an `images` entry in a `kustomization.yaml`
  replaces it with the real name and a fixed tag. The entries for `agents/`
  and `components/` are in the root file, those for `services/` in
  `services/kustomization.yaml`, and those for `kubernetes/` and `realms/` in
  each directory, except the ones for `realms/access/` and `realms/workstation/`,
  which are in the root file too.
- Addresses, replica counts and other values that belong to this one cluster are
  patches in the tree's `kustomization.yaml`.

The workloads in `agents/` have no `app.kubernetes.io/part-of` in their selectors,
because Kubernetes does not let you change the selector of an existing workload.
Their Ingresses use a TLS Secret that `components/certificates.yaml` requests.

A directory in `realms/` is named after its purpose, and the namespace has a name
of its own. `namespaces.yaml` creates it. The `NamespaceTransformer` in the
realm's `kustomization.yaml` puts every object that names no namespace into it.
An object for another namespace, such as a role binding in `default`, states that
namespace. When two objects share a kind and name across namespaces, both state
theirs. A realm must not be a component: the transformer in a component also
changes the objects of the realms listed before it.

| Directory | Namespace | What is in it |
|---|---|---|
| `realms/access/` | `fensalir` | Lofn, which signs people, agents and machines in; Syn, which issues short-lived Kubernetes credentials to the workstations, and the accounts it issues them for |
| `realms/sandbox/` | `lyngvi` | Isolated agent runs: their limits, account, admission and network rules, storage, and the proxy they go out through. The program that starts the runs is in a private repository |
| `realms/workstation/` | `idavoll` | The Sleipnir workstations, where the coding agents run |

The entries for the images of `realms/workstation/` are in the root
`kustomization.yaml`, because the runs and the update workflows read them there.

The Ingress for Sleipnir has two parts that the ingress controller merges. The master
in `agents/ingresses.yaml` holds the host and the TLS Secret, and the minion in
`realms/workstation/` holds the path to the Service. So `idavoll` needs no copy of the
certificate.

The runs use the same image as Sleipnir. The DaemonSet `prepull` keeps it on the
nodes, and a `replacements` entry in the root `kustomization.yaml` copies it from
there into the key `runtime-image` of the ConfigMap `gleipnir`, so an image update
reaches the runs with the same deploy. Rendered alone, the realm holds only a
placeholder. The
admission rules read that ConfigMap by name, so it has no hash. It also holds the
names of the ConfigMaps `egress-ca-cert`, `gleipnir-ca` and `run-tools`, which do
have one: `realms/sandbox/configurations.yaml` makes kustomize write the full names
there, and each run mounts the ones it was started with. The old ones stay in the cluster
until you delete them, which is safe once no run uses them.

The runs hold no credentials. The proxy `egress` replaces a placeholder in their
requests with a token from `agent-tokens.env`, which has these lines for each
account:

```
ACCOUNT.claude=TOKEN
ACCOUNT.muninn=TOKEN
```

The second line is optional: without it, the proxy refuses Muninn to the runs of that
account. `ACCOUNT` may have lowercase letters, digits and dashes. Write the tokens
without quotes. The names of the accounts come from that file alone, so do not write
them in this repository.

The proxy does not start when no account has a `.claude` line, a token is empty, an
account has only `.muninn`, or a key has another form, and then no run reaches
anything. A change of the file changes the name of the Secret, so the deploy restarts
the proxy, which breaks the connections of the runs in progress. The Secret with the
old tokens stays in the cluster until you delete it.

A run that knows the name of another account can write the placeholder of that account
and use its tokens. The proxy does not check which account a run belongs to.

cert-manager keeps the certificate authority of the proxy in the Secret
`egress-ca`. The runs cannot read Secrets, so `egress-ca.crt` is a copy of its
certificate, without the key. To replace the authority:

1. Stop new runs and wait for the current ones to end.
2. Delete the Secret `egress-ca` and wait until cert-manager has created it again.
3. Copy the new certificate, and only that field, into the file:

   ```sh
   kubectl -n lyngvi get secret egress-ca -o 'jsonpath={.data.ca\.crt}' | base64 -d > realms/sandbox/egress-ca.crt
   ```

4. Delete the Secrets `egress-anthropic` and `egress-muninn`, so the new authority
   signs them again.
5. Merge the new file, wait for the deploy, and restart the Deployment `egress`.
6. Run the command of step 3 again and check that `git diff` shows no change. Then
   allow new runs.

The `operator` account can read most objects in every namespace, including Pod
logs and ConfigMaps, but no Secrets. The other permissions are ClusterRoles, and
RoleBindings in `realms/access/rbac.yaml` grant them one namespace at a time:

| ClusterRole | Granted in | What it allows |
|---|---|---|
| `system:syn:user:viewer` | `default`, `idavoll`, `lyngvi` | Read the workloads, events, Services and Ingresses |
| `system:syn:user:log-viewer` | `default` | Read the logs of Pods |
| `system:syn:operator:pod-deleter` | `default`, `idavoll`, `lyngvi` | Delete Pods |

The `user` account can read no ConfigMaps or Secrets. It cannot read the logs in
`idavoll` and `lyngvi`, because they hold the output of private work. Never bind
these roles in `fensalir` or with a ClusterRoleBinding, which would also cover
`fensalir`.

Syn may only create tokens for these two accounts. Fulla stores the sealed files that
Syn opens. Only the workstations reach them, at
`https://syn.fensalir.svc.cluster.local:8443` and
`https://fulla.fensalir.svc.cluster.local:8443`.

Lofn signs people, agents and machines in, and Cloudflare Tunnel sends its public
host name to port 7841. `lofn.env` has these lines, without quotes, as the
[Lofn README](https://github.com/progamesigner/lofn#run) describes. The public keys belong
to the private keys in `fulla.env` and `syn.env`:

```
FULLA_PUBLIC_KEY=JSON
LOFN_DATABASE_URL=URL
LOFN_ISSUER=https://auth.example.com
LOFN_SIGNING_KEYS=JSON
SYN_PUBLIC_KEY=JSON
```

`fulla.env` has these lines, without quotes:

```
FULLA_DATABASE_URL=URL
FULLA_ISSUER=https://auth.example.com
FULLA_PRIVATE_KEY=JSON
```

`syn.env` has these lines, without quotes:

```
SYN_DATABASE_URL=URL
SYN_ISSUER=https://auth.example.com
SYN_PRIVATE_KEY=JSON
SYN_SEALING_KEY=KEY
SYN_TENANT=TENANT
TELEGRAM_CHAT_ID=NUMBER
TELEGRAM_TOKEN=TOKEN
TELEGRAM_USER_ID=NUMBER
```

The workstations need the certificates of Fulla and Syn, which last ten years:

```sh
kubectl -n fensalir get secret fulla-tls -o 'jsonpath={.data.tls\.crt}' | base64 -d > fulla.crt
kubectl -n fensalir get secret syn-tls -o 'jsonpath={.data.tls\.crt}' | base64 -d > syn.crt
```

The workstation and sandbox realms need `ghcr.env` containing `.dockerconfigjson=<DOCKER_CONFIG_JSON>` with `read:packages` access.

## Render one component

You need `kubectl` 1.21 or newer, or `kustomize`, and access to GitHub. Nothing
here talks to a cluster. Make an empty directory with this `kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
components:
- https://github.com/progamesigner/manifests//components/apprise?ref=master
images:
- name: apprise/apprise
  newName: caronc/apprise
  newTag: 1.1.8
namespace: demo
```

Then render it:

```sh
kubectl kustomize .
```

It prints one Deployment named `apprise` in the namespace `demo`, with the image
`caronc/apprise:1.1.8`. `kustomize build .` does the same.

## Reuse a component

That file is also how you use a component in your own cluster. Before you apply
the result, adapt it:

- Replace `master` with a commit ID. The branch changes often and without notice.
- Give every placeholder image an `images` entry. A placeholder you leave out is
  pulled as `latest` from a name that may not exist.
- Add the Service, and the Ingress if you want one. Copy them from the tree's
  `services.yaml` and `ingresses.yaml`.
- Check `storages.yaml`. The claims ask for the storage classes `ceph-cephfs`
  and `ceph-rbd`, so patch them to a class your cluster has.
- Some components read `.env` and other files that `.gitignore` keeps out of the
  repository, and a remote reference cannot supply them. For those, copy the
  directory and write the files yourself.

## Development

To render the whole tree from a checkout, first create empty stand-ins for the
ignored files. This fetches upstream resource definitions from GitHub and
prints about 400 objects.

```sh
xargs touch < .gitignore
kubectl kustomize . > /tmp/rendered.yaml
```

To check a change, render before and after it and read the `diff` of the two
files. A generated ConfigMap or Secret gets a new name when its content
changes, so every workload that uses it shows up in the diff and will restart.

Every target in the `Makefile` runs `kubectl apply` against the cluster your
`kubectl` currently points at. That includes `dry-run` and `validate`, which
change nothing but still connect, and `deploy`, which applies the whole tree.
Rendering is enough to review a change.

Working with a coding agent? It reads [AGENTS.md](AGENTS.md), which also
describes the conventions the manifests follow.

## Gleipnir

`agents/gleipnir` is an internal Run control API that starts isolated gVisor Jobs.
The root tree keeps it at zero replicas. `agents/gleipnir/gleipnir.yaml` lists the kinds
of run and the clients that may start them.

The runs and the proxy `egress` trust the certificates in `realms/sandbox/gleipnir-ca.crt`:
the authority of Gleipnir and the one in `egress-ca.crt`. Until the service has its
authority, the file holds only the second one. Before you raise the replicas:

1. Replace the image `localhost/gleipnir:pending` in the root `kustomization.yaml` with a
   published one. The runs get the same image.
2. Add the clients to `gleipnir.yaml`.
3. Write both certificates into the file:

   ```sh
   kubectl -n default get secret gleipnir-ca -o 'jsonpath={.data.ca\.crt}' | base64 -d | cat realms/sandbox/egress-ca.crt - > realms/sandbox/gleipnir-ca.crt
   ```

Write the file again when either authority changes.

## License

The [MIT License](LICENSE) covers the original Kubernetes manifests, configuration
files and scripts in this repository. Third-party material retains its own terms.
