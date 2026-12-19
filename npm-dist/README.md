# npm-dist

Templates for publishing `agent-vm` to npm.

## Layout

- `agent-vm/`: Main package with a JS launcher (`bin/agent-vm.js`) that detects `${platform}-${arch}` and executes the binary from the matching platform `optionalDependency`.
- `agent-vm-linux-x64/`, `agent-vm-linux-arm64/`: Per-platform packages shipping `bin/agent-vm`, `bin/msb`, and `lib/libkrunfw.so.<version>` (version from `vendor/microsandbox/justfile`). `agent-vm` resolves `msb` and `libkrunfw` relative to `current_exe()`, so a separate microsandbox install does not shadow them.

To add another platform later, update `PLATFORM_PACKAGES` in `agent-vm/bin/agent-vm.js` and `optionalDependencies` in `agent-vm/package.json`.

## Releases

`.github/workflows/release-npm.yml` populates each platform package's `bin/` and `lib/`, sets all `package.json` versions to the release tag, and publishes each package.

The standard boot image is maintained in [agent-vm-images](https://github.com/gregwebs/agent-vm-images). Before releasing a launcher with a new initial image recommendation, follow the release checklist in [CONTRIBUTING.md](../CONTRIBUTING.md#release--version-bump).

## Local smoke test (Linux)

1. Copy these templates into a temporary staging directory, add `bin/` and `lib/` binaries, and align all `package.json` versions.
2. Pack both packages with `npm pack --ignore-scripts`.
3. Install into a private prefix:

   ```bash
   npm install --prefix "$OWNED_PREFIX" --ignore-scripts PLATFORM.tgz MAIN.tgz
   ```

4. Check the tarball listings for unwanted source files and run `$OWNED_PREFIX/node_modules/.bin/agent-vm --help` with isolated `HOME`, `AGENT_VM_STATE_DIR`, and `AGENT_VM_SHARE_MSB_CACHE=0`.
5. For full VM verification, run `script/test/e2e.sh released-image` against the installed binary.
