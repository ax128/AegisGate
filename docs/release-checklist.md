# Release checklist

Use one release PR and one tag. Do not publish a tag from a branch with unresolved optimization PRs.

1. Update `pyproject.toml` version and the dated `CHANGELOG.md` entry.
2. Run the affected tests and `uv lock --check`; keep `uv.lock` in the same PR as dependency changes.
3. Merge the release PR, then create the matching `vX.Y.Z` tag from the merged commit.
4. The release workflow verifies the tag, package metadata, and `aegisgate.__version__` before building.
5. The workflow publishes wheel/sdist and a GHCR image tagged with the release and `latest`, with provenance and SBOM enabled.
6. Review the Trivy result and the deployment capability matrix before announcing the release.
7. Roll back by redeploying the previous package/image tag; do not mutate the lockfile or deployment data during rollback.

A release is not considered complete when only a Docker image or only a Python artifact exists. The package tag, image tag, changelog entry, and compatibility matrix must identify the same version.
