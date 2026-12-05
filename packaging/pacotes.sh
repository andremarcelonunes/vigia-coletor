#!/bin/sh
# Monta os pacotes .deb e .rpm do coletor a partir de um binário já construído.
#   packaging/pacotes.sh <binário> <x86_64|arm64> <versão> <diretório de saída>
# Precisa de dpkg-deb e de rpmbuild (no Ubuntu: apt-get install rpm).
#
# O pacote instala o programa em /usr/bin, a unidade do systemd, um arquivo de configuração de
# exemplo em /etc/vigia-coletor.conf e cria o usuário do serviço. Não liga o serviço: o
# arquivo de exemplo ainda não diz para onde enviar.
set -eu
bin=$1 arch=$2 version=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)
case "$arch" in
  x86_64) deb_arch=amd64 rpm_arch=x86_64 ;;
  arm64) deb_arch=arm64 rpm_arch=aarch64 ;;
  *) echo "arquitetura desconhecida: $arch" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# O que vai para o disco, igual nos dois pacotes.
root=$work/root
install -D -m 0755 "$bin" "$root/usr/bin/vigia-coletor"
install -D -m 0644 "$here/vigia-coletor.service" "$root/lib/systemd/system/vigia-coletor.service"
sed -i 's#/usr/local/bin/vigia-coletor#/usr/bin/vigia-coletor#g' "$root/lib/systemd/system/vigia-coletor.service"
install -D -m 0640 "$here/../coletor.exemplo.conf" "$root/etc/vigia-coletor.conf"
install -D -m 0644 "$here/../README.md" "$root/usr/share/doc/vigia-coletor/README.md"
# Os conectores prontos: scripts que o coletor roda para buscar em ferramentas sem webhook.
for f in comum.py nagios.py solarwinds.py comum.ps1 vcenter.ps1 scom.ps1; do
  install -D -m 0644 "$here/../conectores/$f" "$root/usr/share/vigia-coletor/conectores/$f"
done

cat > "$work/postinst" <<'SH'
#!/bin/sh
set -e
if ! getent passwd vigia-coletor >/dev/null; then
  useradd --system --home /var/lib/vigia-coletor --shell /usr/sbin/nologin vigia-coletor
fi
install -d -o vigia-coletor -g vigia-coletor -m 0750 /var/lib/vigia-coletor
# As versões que o coletor baixou sozinho saem: o pacote é a versão que vale.
rm -rf /var/lib/vigia-coletor/program
chgrp vigia-coletor /etc/vigia-coletor.conf
chmod 0640 /etc/vigia-coletor.conf
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  # Numa atualização, o serviço que já rodava passa ao programa novo.
  if systemctl is-active --quiet vigia-coletor; then systemctl restart vigia-coletor || true; fi
fi
echo "vigia-coletor: edite /etc/vigia-coletor.conf e ligue com: systemctl enable --now vigia-coletor"
SH
cat > "$work/prerm" <<'SH'
#!/bin/sh
set -e
# Só ao remover de vez, não ao atualizar (deb: "remove"; rpm: 0).
if [ "$1" = "remove" ] || [ "$1" = "0" ]; then
  if [ -d /run/systemd/system ]; then systemctl disable --now vigia-coletor 2>/dev/null || true; fi
fi
SH
chmod 0755 "$work/postinst" "$work/prerm"

# --- .deb
deb=$work/deb
mkdir -p "$deb/DEBIAN"
cp -a "$root/." "$deb/"
cp "$work/postinst" "$work/prerm" "$deb/DEBIAN/"
echo /etc/vigia-coletor.conf > "$deb/DEBIAN/conffiles"
cat > "$deb/DEBIAN/control" <<CTL
Package: vigia-coletor
Version: $version
Architecture: $deb_arch
Maintainer: vigia
Section: admin
Priority: optional
Description: Coletor do vigia
 Recebe syslog, traps SNMP, e-mail e linhas de log na rede de quem usa o vigia
 e os envia ao vigia por HTTPS. Um binário só, sem dependências.
CTL
dpkg-deb --build --root-owner-group "$deb" "$out/vigia-coletor_${version}_${deb_arch}.deb" >/dev/null

# --- .rpm
if command -v rpmbuild >/dev/null; then
  cat > "$work/coletor.spec" <<SPEC
Name: vigia-coletor
Version: $(echo "$version" | tr '-' '~')
Release: 1
Summary: Coletor do vigia
License: Proprietary
BuildArch: $rpm_arch
AutoReqProv: no
%description
Recebe syslog, traps SNMP, e-mail e linhas de log na rede de quem usa o vigia
e os envia ao vigia por HTTPS. Um binário só, sem dependências.
%install
mkdir -p %{buildroot}
cp -a $root/. %{buildroot}/
%files
%attr(0755,root,root) /usr/bin/vigia-coletor
%attr(0644,root,root) /lib/systemd/system/vigia-coletor.service
%config(noreplace) %attr(0640,root,root) /etc/vigia-coletor.conf
%doc /usr/share/doc/vigia-coletor/README.md
/usr/share/vigia-coletor
%post
$(sed 1,2d "$work/postinst")
%preun
$(sed 1,2d "$work/prerm")
SPEC
  rpmbuild -bb --quiet --target "$rpm_arch" --define "_topdir $work/rpm" --define "_binary_payload w2.xzdio" "$work/coletor.spec"
  cp "$work"/rpm/RPMS/*/*.rpm "$out/vigia-coletor-${version}-1.${rpm_arch}.rpm"
fi
ls -l "$out"
