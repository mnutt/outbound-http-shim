#!/bin/bash
set -euo pipefail
cert_dir=${1:?usage: make-certs.sh DIRECTORY}
mkdir -p "$cert_dir"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$cert_dir/ca.key" -out "$cert_dir/ca.crt" -days 2 -subj '/CN=Shim isolated test CA' 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$cert_dir/server.key" -out "$cert_dir/server.csr" -subj '/CN=localhost' 2>/dev/null
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$cert_dir/extensions"
openssl x509 -req -in "$cert_dir/server.csr" -CA "$cert_dir/ca.crt" -CAkey "$cert_dir/ca.key" -CAcreateserial -out "$cert_dir/server.crt" -days 1 -extfile "$cert_dir/extensions" 2>/dev/null
