#!/bin/sh
# Assina os programas de uma versão do coletor com a chave de lançamento.
#   packaging/assinar.sh <chave privada> <diretório da versão>
# Ao lado de cada vigia-coletor-<sistema>-<arquitetura>[.exe] do diretório, e de cada
# beyla-linux-<arq> e perfilador-linux-<arq> (o instalador de Linux com APM os baixa da
# prateleira, assinados como o coletor), escreve um .sig com
# a assinatura Ed25519 dos bytes do arquivo, em binário, 64 bytes. Os SBOM (*.cdx.json, a lista
# de componentes em CycloneDX que a rotina produz ao lado dos programas e das imagens) são
# assinados também, quando estão no diretório: a prateleira do vigia os serve, e quem os recebe
# confere que são os do lançamento. É o último passo de um
# lançamento, à mão, com a chave offline: o vigia só oferece um programa que tem o .sig ao lado,
# e o coletor só aceita um que a assinatura confere com a chave compilada nele.
#
# Precisa de um OpenSSL 3 (o -rawin do pkeyutl, para Ed25519). O openssl do macOS é o LibreSSL,
# que não tem Ed25519 nem -rawin: lá, use o do Homebrew,
#   OPENSSL=$(brew --prefix openssl@3)/bin/openssl packaging/assinar.sh lancamento.key dist/0.9.0
set -eu
openssl=${OPENSSL:-openssl}
key=$1 dir=$2
signed=0
for file in "$dir"/vigia-coletor-* "$dir"/beyla-linux-* "$dir"/perfilador-linux-*; do
  [ -f "$file" ] || continue
  case "$file" in *.sig|*.sha256|*.txt|*.deb|*.rpm|*.msi|*.tar.gz|*.zip) continue ;; esac
  "$openssl" pkeyutl -sign -inkey "$key" -rawin -in "$file" -out "$file.sig"
  size=$(wc -c < "$file.sig" | tr -d ' ')
  if [ "$size" != 64 ]; then
    echo "$file.sig tem $size bytes, e não 64: a chave é Ed25519?" >&2
    rm -f "$file.sig"
    exit 1
  fi
  # Confere com a pública tirada da própria chave, para não publicar uma assinatura que não vale.
  "$openssl" pkeyutl -verify -inkey "$key" -rawin -in "$file" -sigfile "$file.sig" >/dev/null
  case "$file" in *.cdx.json) echo "assinado (SBOM): $file" ;; *) echo "assinado: $file" ;; esac
  signed=$((signed + 1))
done
if [ "$signed" = 0 ]; then
  echo "nenhum vigia-coletor-*, beyla-linux-* ou perfilador-linux-* em $dir" >&2
  exit 1
fi
