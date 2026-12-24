#!/bin/sh
# Used by `cargo run`, and so by `tauri dev`. The Keychain ties "Always Allow"
# to the signature, and an unsigned build gets a new one every time.
bin=$1
shift
if [ "$(basename "$bin")" = adams ]; then
    codesign --force --identifier com.jeffkaufman.adams \
        --sign "${ADAMS_SIGN_IDENTITY:-Apple Development}" "$bin" ||
        echo "Not signed: macOS will ask for Keychain access again" >&2
fi
exec "$bin" "$@"
