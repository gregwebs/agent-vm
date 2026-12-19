# ADR-0071: Launch builds skip an unchanged export

## Status

Accepted.

## Context

Launch builds ([ADR-0061](0061-explicit-launch-builds.md)) previously ran `docker buildx build --output type=oci,dest=-` on every launch. Even when every BuildKit step was cached, BuildKit re-exported and transferred the full OCI tarball (measured at 7.3-7.7 s for a 633 MB image).

Running the same build with `--output type=image,oci-mediatypes=true,store=false --metadata-file F` computes `containerimage.digest` without writing the Docker image store. On both the `docker` and `docker-container` drivers, this digest matches the OCI export's manifest digest and takes ~0.32-0.73 s warm. Setting `oci-mediatypes=true` is required so the `docker` driver does not report a Docker-format manifest digest that differs from the OCI export.

## Decision

1. **Probe before export.** Every launch build runs the probe command first using `--output type=image,oci-mediatypes=true,store=false --metadata-file F`. Docker decides whether inputs changed, while `agent-vm` hashes no files and stores no separate build record.
2. **Cache lookup by probe digest.** For probe digest `D`, the launch reads `<internal name>@D` cache-only under the shared publication barrier. On a hit, it boots that image and skips both OCI export and publication, leaving `:latest` untouched.
3. **Fallback on miss.** On a cache miss, launch runs the normal OCI export and publication path. If the published digest differs from `D`, a debug log records both.
4. **Shared argument list.** Probe and export share one build argument list differing only in `--output` and `--metadata-file`, preventing drift across platform, provenance, SBOM, media types, and compression flags.
5. **Fail-safe probe degradation.** After a zero probe exit, any missing metadata file, absent or malformed `containerimage.digest`, or failed cache read falls back to the OCI export with a debug log. A non-zero probe exit fails the launch directly without re-running.
6. **No approval side effects.** The probe creates no image pin or approval.

## Alternatives

- **Record probe digests in image pins**: rejected because pins are project-scoped approvals, and the cache check is required regardless.
- **Probe into the Docker image store** (`store=true` or named `type=image`): rejected because it leaves duplicate images per Dockerfile in Docker's store.
- **Persistent OCI layout directory** (`type=oci,tar=false`): rejected because it requires per-Dockerfile directories, garbage collection, concurrency locking, and a directory-capable loader.
- **Use `type=cacheonly` progress stream**: rejected because it relies on an undocumented vertex schema rather than a standard image digest.

## Consequences

- Repeated launches of an unchanged Dockerfile pay only the probe instead of the tarball export.
- Changed builds pay both the probe and the export, and cold builds pay export overhead inside the probe as well because `store=false` skips storing rather than exporting.
- Switching builders can change `D` for identical inputs, causing one cache miss before hits resume.
- If a future `buildx` release diverges between probe and export digests, launches fall back safely to full export speed rather than booting wrong content.
- Legacy non-containerd `docker` drivers cannot run `type=oci` exports and fail as before, at worst leaving a dangling Docker-store image if `store=false` is ignored.
