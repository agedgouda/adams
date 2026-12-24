# Adams

macOS menu-bar app (Tauri 2, Rust, Vue) that patches vulnerable and outdated
dependencies in GitHub repos.

It finds vulnerable and outdated packages and tries each update in a throwaway
checkout: patch, audit, test and build. Updates that pass are pushed to the default
branch only for repos where that is ticked in Findings; all others are dry runs.
Pushes are never forced. Your own checkouts are then brought up to date, or an
app-owned clone is used for repos you have no checkout of.

When an update fails, Claude Code (`claude`) gets two goes at a small fix, which goes
through the same checks. If GitHub Actions fails after a push, the failed jobs run
again once, then Claude Code gets one pushed fix, then the update and its fix are
undone and that version isn't tried again. None of this happens while Adams or the
repo is paused, or where pushing is off.

Ordinary releases are tried once they are three days old (see Settings), and aren't listed
before that. Until then, the newest version that is old enough is used instead. Security fixes don't wait, but a
security problem is only listed once a version that fixes it is out.

An update that can't be fixed is taken off the list, and its Dependabot alerts are
dismissed on GitHub. It comes back when there is another version to try; for an
ordinary major update, that is the next major version. Remove does the same by hand,
but leaves the alerts on GitHub open; Put back undoes it.

Updates run the repos' own install scripts, tests and builds on this Mac, and Claude
Code runs there without asking for permission.
If you use Claude Code's sandbox, Adams adds access for its own runs only: the checkout
being fixed, the npm and Composer caches, Herd's PHP and Node, and the package sites.

Scans use the `composer`, `npm` and `cargo` from your login shell's PATH, plus
`cargo-audit` and `cargo-outdated`.

```sh
npm install
npm run tauri dev      # run
npm run tauri build    # bundle
npm test               # UI text
cd src-tauri && cargo test
cargo test -- --ignored # also scan a real project; needs network
```

Settings are in `~/Library/Application Support/com.jeffkaufman.adams`, with the
clones in its `clones` folder and Rust build output in `cache`. Secrets are only in the Keychain.
