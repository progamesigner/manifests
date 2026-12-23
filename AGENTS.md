# Working on these manifests

This repository describes one running Kubernetes cluster that people use every day. Read README.md for how the trees, components and image versions fit together.

## What good work looks like here

- Merging is deploying. When a change reaches `master`, automation outside this repository applies it to the live cluster. Work out what your change will restart, and tell the person you work for when it touches storage, networking, DNS or a database, because everything else depends on those.
- Renaming a volume claim or a StatefulSet, or changing its storage class, leaves the data behind on an object nothing uses any more. Treat that as a migration and ask first.
- A component should stay reusable by itself, so values that belong only to this cluster, such as addresses and replica counts, go in the patches of the tree's `kustomization.yaml`.
- A manifest names an image by a placeholder ending in `:latest`, and an `images` entry replaces it with a fixed tag. A new image needs both, or the cluster pulls whatever `latest` is that day.
- Secrets come from `secretGenerator`, which reads `.env` files that `.gitignore` lists one by one, and workloads refer to the generated Secret by its plain name. A new ignored file has to exist where the deploy runs, so tell the person you work for before a change depends on one.
- Pods get no more than they use. A new workload states `automountServiceAccountToken`, `serviceAccountName` and its resource requests, and adds a capability only when the program fails without it.
- Match the file you are in. Keys are alphabetical, except that a list item starts with `name`, a container continues with `image`, `command` and `args`, and `initContainers` comes before `containers`. Lists of variables, volumes and mounts are sorted by name. Every workload carries the three `app.kubernetes.io` labels, and the files have no comments.

## How to know a change is right

- Render the tree before and after your change, as "Development" in README.md shows, and read the diff. It should contain what you meant and nothing else.
- Rendering needs no cluster. Leave the `Makefile` targets and every other `kubectl` command that connects alone: they act on whatever cluster the machine is logged in to.
- kustomize renames generated ConfigMaps and Secrets and fixes the references it knows about. For a custom resource it only knows the fields listed in the tree's `configurations.yaml`, so check in the render that a new reference got the renamed target.

## Writing the documentation

- README.md explains the layout and how to reuse a component. Update it when either changes, and try every command you write.
- Keep examples neutral. Values from the manifests, such as addresses, host names and anything read from a Secret, stay out of the documentation.
