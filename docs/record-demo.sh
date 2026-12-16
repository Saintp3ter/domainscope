#!/usr/bin/env bash
# Records a terminal demo of domainscope and turns it into docs/demo.gif for the README.
#
# Needs (Kali/Debian):  sudo apt install asciinema
#   agg (asciinema GIF generator): download the binary for your system from
#   https://github.com/asciinema/agg/releases , make it executable and put it on your PATH.
#
# Usage, from the repo root:  bash docs/record-demo.sh [nmap-xml-file]
# Pass an nmap XML from a host you own (e.g. your Metasploitable VM) to include the CVE demo;
# otherwise the bundled sample scan is used.
set -euo pipefail

NMAP_XML="${1:-tests/sample_nmap.xml}"
CAST="docs/demo.cast"

cat > /tmp/domainscope-demo.sh <<SCRIPT
#!/usr/bin/env bash
type_run() { printf '\$ '; for ((i=0;i<\${#1};i++)); do printf '%s' "\${1:i:1}"; sleep 0.03; done; echo; eval "\$1"; sleep 2; }
clear
type_run "./domainscope.py example.com -m dns,tls,email"
type_run "./domainscope.py -u torvalds"
type_run "./domainscope.py --import-nmap $NMAP_XML"
SCRIPT
chmod +x /tmp/domainscope-demo.sh

asciinema rec --overwrite --cols 110 --rows 32 -c /tmp/domainscope-demo.sh "$CAST"
agg --theme monokai --font-size 14 "$CAST" docs/demo.gif
echo "Done: docs/demo.gif. Commit it, then uncomment the demo line near the top of README.md."
