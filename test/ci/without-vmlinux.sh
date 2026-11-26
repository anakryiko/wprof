#!/bin/sh
# Hide the vmlinux search directories from the command and its children.
exec unshare --mount --propagation private -- sh -ec '
    for dir in "/usr/lib/modules/$(uname -r)" /boot; do
        if [ -d "$dir" ]; then
            mount -t tmpfs tmpfs "$dir"
        fi
    done
    exec "$@"
' sh "$@"
