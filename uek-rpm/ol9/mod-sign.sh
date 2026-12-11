#! /bin/bash

# The modules_sign target checks for corresponding .o files for every .ko that
# is signed. This doesn't work for package builds which re-use the same build
# directory for every flavour, and the .config may change between flavours.
# Sign the installed .ko files for each flavour before RPM compresses them.

# This essentially duplicates the 'modules_sign' Kbuild target and runs the
# same commands for those modules.

parallel=1
set -o pipefail

while [[ $# -gt 0 ]]; do
    case $1 in
        -j) parallel=$2
            shift;;
        -j*) parallel=${1#-j};;
        *) break;;
    esac
    shift
done

moddir=$1
dgst=$2

MODSECKEY="./certs/signing_key.pem"
MODPUBKEY="./certs/signing_key.x509"

# Without a destination argument, sign-file replaces the module after signing.
find "$moddir" -type f -name '*.ko' -print0 |
    xargs -0r -P "$parallel" -n 1 ./scripts/sign-file -- "$dgst" \
        "${MODSECKEY}" "${MODPUBKEY}"
