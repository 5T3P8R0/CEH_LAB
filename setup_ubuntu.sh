#!/usr/bin/env bash
# =====================================================================
#  CONSOLIDATED UBUNTU BASE-IMAGE SETUP  (all Linux targets)
#  ONE golden Ubuntu Server image (22.04 / 24.04) that every Linux lab
#  machine clones from: app01, db01, legacy01, victim01, and the Module 02
#  external target. The image carries the full package superset plus every
#  module's payload; a single module's configuration is applied at deploy
#  time with `--activate`, so the config-exclusive modules (scanning,
#  vuln-versions, IDS/firewall) never pollute one another.
#
#  USAGE
#    sudo bash setup_ubuntu.sh --build
#        Install the package superset + stage all payloads. Run once to
#        make the golden image. Starts NO module services.
#
#    sudo bash setup_ubuntu.sh --activate <module> <role>
#        Specialise a clone for one module. Stops every other module's
#        services first, then applies that module+role's exact config.
#        role is only needed for modules that touch more than one machine.
#
#  MODULE / ROLE MATRIX  (which clone runs which profile)
#    m02  m02target(10.10.20.10)   DNS+web+whois (SEPARATE /24 - external)
#    m03  app01(.10) | db01(.20)   scan targets (exact clean port lists)
#    m04  app01(.10)               SMB/SNMP/NFS/SMTP/NTP enumeration
#    m05  legacy01(.40)            deliberately-vulnerable web + banners
#    m08  victim01(.66)            cleartext traffic generator -> app01
#    m09  app01(.10) | victim01    mail relay + portal  /  mail auto-agent
#    m10  app01(.10)               weakened DoS baseline (Apache + sysctl)
#    m11  app01(.10)               insecure session portal :8080
#    m12  app01(.10)               Suricata IDS + iptables + traps
#    m13  legacy01(.40)            LegacyStack web :80
#    m14  app01(.10)               vulnerable web app :8088
#    m15  app01(.10)               SQLi vendor portal :8090
#    m18  app01(.10)               IoT :2323 + PLC/Modbus :502
#    m19  app01(.10)               mock cloud S3/SSRF/IMDS
#
#  EXTERNAL PAYLOAD FILES (delivered with each module) must be staged into
#  /opt/lab-artifacts/<mNN>/ before --activate:
#    m09/ victim-agent.py        m11/ portal_app.py      m12/ trap_services.py
#    m13/ legacyweb.py           m14/ webapp2.py         m15/ sqliapp.py
#    m18/ iot_device.py plc_sim.py                       m19/ cloud_sim.py
#
#  SAFETY: harmless lab stand-ins only, isolated network. IP addresses are
#  assigned by the clone's network config; this script sets hostnames.
# =====================================================================

set -u
export DEBIAN_FRONTEND=noninteractive
ART="/opt/lab-artifacts"

need_root () { [ "$(id -u)" -eq 0 ] || { echo "Run with sudo/root."; exit 1; }; }
ufw_off () { command -v ufw >/dev/null && ufw disable >/dev/null 2>&1 || true; }
have_art () { # have_art mNN file
  if [ -f "${ART}/$1/$2" ]; then return 0; fi
  echo "[MISSING] external payload ${ART}/$1/$2 — stage it, then re-activate $1"; return 1
}

# =====================================================================
#  BUILD: package superset + payload staging (no services started)
# =====================================================================
do_build () {
  need_root
  apt-get update
  # Union of every Ubuntu module's packages
  apt-get install -y \
    openssh-server apache2 vsftpd snmpd iptables postgresql \
    nfs-kernel-server rpcbind postfix python3 \
    bind9 bind9-utils suricata curl ftp dnsutils || true
  apt-get install -y ntpsec || apt-get install -y ntp || true
  ufw_off
  mkdir -p "$ART" /opt/lab
  # Leave SSH on (compatible with every module); everything else is applied per-activation.
  systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd 2>/dev/null || true
  deactivate_all
  echo "[build] Ubuntu golden image ready. Clone it, set the role IP, then --activate <module> <role>."
}

# =====================================================================
#  DEACTIVATE: return the box to a neutral state before applying a module
# =====================================================================
deactivate_all () {
  local svc
  for svc in apache2 vsftpd snmpd postgresql nfs-server rpcbind postfix \
             ntpsec ntp suricata tb-suricata tb-trap tb-iot tb-plc tb-cloud \
             tbportal tb-webapp2 tb-sqliapp tb-legacyweb labwhois named bind9 \
             lab-tealtrack lab-admin9000 lab-firewall lab-sync-agent \
             lab-office-traffic lab-ftpbanner lab-victim-agent; do
    systemctl disable --now "$svc" 2>/dev/null || true
  done
  iptables -F INPUT 2>/dev/null || true
  # Drop any per-module apache drop-ins so the next module starts clean
  for c in lab-dirs lab-php; do a2disconf "$c" >/dev/null 2>&1 || true; done
  rm -f /etc/apache2/conf-available/lab-dirs.conf /etc/apache2/conf-available/lab-php.conf 2>/dev/null || true
}

# =====================================================================
#  MODULE PROFILES  (faithful to each module's original setup script)
# =====================================================================

m02_m02target () {
  local TARGET_IP="${TARGET_IP:-10.10.20.10}" DOMAIN="tealbrook.lab"
  apt-get install -y bind9 bind9-utils apache2 python3 >/dev/null 2>&1 || true
  cat > /etc/bind/named.conf.options <<EOF
options {
    directory "/var/cache/bind";
    recursion no;
    allow-query { any; };
    listen-on { any; };
    listen-on-v6 { none; };
    version "TB-DNS 2.1 (internal build)";
    dnssec-validation no;
};
EOF
  cat > /etc/bind/named.conf.local <<EOF
zone "${DOMAIN}" {
    type master;
    file "/etc/bind/db.${DOMAIN}";
    allow-transfer { any; };
};

zone "20.10.10.in-addr.arpa" {
    type master;
    file "/etc/bind/db.10.10.20";
    allow-transfer { any; };
};
EOF
  cat > /etc/bind/db.${DOMAIN} <<EOF
\$TTL 3600
@       IN  SOA ns1.${DOMAIN}. hostmaster.${DOMAIN}. (
                2025100301 ; serial
                7200       ; refresh
                1800       ; retry
                1209600    ; expire
                3600 )     ; minimum
@           IN  NS     ns1.${DOMAIN}.
@           IN  NS     ns2.${DOMAIN}.
@           IN  MX 10  mail.${DOMAIN}.
@           IN  MX 20  mx-backup.mailrelay.example.
@           IN  A      ${TARGET_IP}
@           IN  TXT    "v=spf1 ip4:10.10.20.25 include:_spf.mailrelay.example -all"
@           IN  TXT    "site-verification=tb-81c4f0a9"
ns1         IN  A      ${TARGET_IP}
ns2         IN  A      10.10.20.11
www         IN  A      ${TARGET_IP}
dev         IN  A      ${TARGET_IP}
dev         IN  TXT    "owner=kunal.shah env=staging"
mail        IN  A      10.10.20.25
vpn         IN  A      10.10.20.30
hr-old      IN  A      10.10.20.44
jenkins     IN  A      10.10.20.52
backup01    IN  A      10.10.20.60
backup01    IN  HINFO  "Dell-PowerEdge-R640" "Ubuntu-18.04"
portal      IN  CNAME  www.${DOMAIN}.
careers     IN  CNAME  www.${DOMAIN}.
EOF
  cat > /etc/bind/db.10.10.20 <<EOF
\$TTL 3600
@       IN  SOA ns1.${DOMAIN}. hostmaster.${DOMAIN}. (
                2025100301 7200 1800 1209600 3600 )
@       IN  NS  ns1.${DOMAIN}.
11      IN  PTR ns2.${DOMAIN}.
25      IN  PTR mail.${DOMAIN}.
30      IN  PTR vpn.${DOMAIN}.
44      IN  PTR hr-old.${DOMAIN}.
52      IN  PTR jenkins.${DOMAIN}.
60      IN  PTR backup01.${DOMAIN}.
77      IN  PTR cctv-gate.${DOMAIN}.
EOF
  named-checkconf
  named-checkzone ${DOMAIN} /etc/bind/db.${DOMAIN}
  named-checkzone 20.10.10.in-addr.arpa /etc/bind/db.10.10.20
  systemctl enable named 2>/dev/null || systemctl enable bind9
  systemctl restart named 2>/dev/null || systemctl restart bind9

  a2enmod headers >/dev/null
  local WEB=/var/www/tealbrook DEV=/var/www/tealbrook-dev
  rm -rf "$WEB" "$DEV"; mkdir -p "$WEB/old-site" "$WEB/internal-docs" "$DEV"
  cat > "$WEB/index.html" <<'EOF'
<!DOCTYPE html>
<html>
<head><title>Tealbrook Logistics - Moving India's Goods Since 2009</title></head>
<body>
<!-- TODO: remove the test login at /staff-login-test.html before go-live. - FQ -->
<h1>Tealbrook Logistics Pvt. Ltd.</h1>
<p>Warehousing and road freight across South India. Head office: Guindy, Chennai.</p>
<ul>
  <li><a href="team.html">Our Team</a></li>
  <li><a href="careers.html">Careers</a></li>
  <li><a href="contact.html">Contact</a></li>
</ul>
<p>Track your shipment on our <a href="http://portal.tealbrook.lab/">customer portal</a>.</p>
<footer>&copy; Tealbrook Logistics. Site built on TealCMS.</footer>
</body>
</html>
EOF
  cat > "$WEB/team.html" <<'EOF'
<!DOCTYPE html>
<html><head><title>Our Team - Tealbrook Logistics</title></head>
<body>
<h1>Leadership Team</h1>
<table border="1">
<tr><th>Name</th><th>Role</th><th>Email</th></tr>
<tr><td>Anika Rao</td><td>Chief Executive Officer</td><td>anika.rao@tealbrook.lab</td></tr>
<tr><td>Deepak Nair</td><td>Head of Finance</td><td>deepak.nair@tealbrook.lab</td></tr>
<tr><td>Kunal Shah</td><td>IT Manager</td><td>kunal.shah@tealbrook.lab</td></tr>
<tr><td>Leela Thomas</td><td>HR Lead</td><td>leela.thomas@tealbrook.lab</td></tr>
<tr><td>Farhan Qureshi</td><td>Network Engineer</td><td>farhan.qureshi@tealbrook.lab</td></tr>
</table>
</body></html>
EOF
  cat > "$WEB/careers.html" <<'EOF'
<!DOCTYPE html>
<html><head><title>Careers - Tealbrook Logistics</title></head>
<body>
<h1>We're Hiring: Systems Administrator (Chennai, on-site)</h1>
<h2>What you'll do</h2>
<ul>
  <li>Look after our two FortiGate 100F firewalls and site-to-site VPN</li>
  <li>Manage Windows Server 2019 Active Directory for 180 users</li>
  <li>Maintain our VMware ESXi 7.0 cluster (3 hosts)</li>
  <li>Support the Zimbra 8.8 mail server and spam filtering</li>
  <li>Keep the Jenkins build server patched</li>
</ul>
<h2>Nice to have</h2>
<ul><li>Experience with Veeam Backup &amp; Replication 11</li></ul>
<p>Send your CV to careers@tealbrook.lab</p>
</body></html>
EOF
  cat > "$WEB/contact.html" <<'EOF'
<!DOCTYPE html>
<html><head><title>Contact - Tealbrook Logistics</title></head>
<body>
<h1>Contact Us</h1>
<p>Tealbrook Logistics Pvt. Ltd.<br>4th Floor, Lotus Tech Park, Guindy, Chennai 600032</p>
<p>Phone: +91-44-5550-0178<br>Email: hello@tealbrook.lab</p>
</body></html>
EOF
  cat > "$WEB/robots.txt" <<'EOF'
User-agent: *
Disallow: /old-site/
Disallow: /internal-docs/
EOF
  cat > "$WEB/old-site/index.html" <<'EOF'
<!DOCTYPE html>
<html><head><title>Tealbrook Logistics (2019 site)</title></head>
<body>
<h1>Tealbrook Logistics - Welcome!</h1>
<p>Need IT help? Contact our network admin Rahul Verma at rahul.verma@tealbrook.lab, extension 4410.</p>
<p>Staff working from home can connect through https://vpn.tealbrook.lab using their AD username.</p>
<p>Default password for new staff accounts is shared by HR on day one.</p>
</body></html>
EOF
  cat > "$WEB/internal-docs/readme.txt" <<'EOF'
Internal documents. Please do not share outside Tealbrook.
EOF
  python3 - "$WEB/internal-docs/vendor_onboarding.pdf" <<'PYEOF'
import sys
out = sys.argv[1]
text = b"BT /F1 14 Tf 72 720 Td (Tealbrook Logistics - Vendor Onboarding Checklist) Tj ET"
objs = [
 b"<< /Type /Catalog /Pages 2 0 R >>",
 b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
 b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
 b"<< /Length " + str(len(text)).encode() + b" >>\nstream\n" + text + b"\nendstream",
 b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
 b"<< /Title (Vendor Onboarding Checklist) /Author (kshah) /Creator (Microsoft Word 2016) "
 b"/Producer (Microsoft: Print To PDF) /Subject (\\\\\\\\TB-FS01\\\\Shared\\\\Procurement\\\\vendor_onboarding.docx) "
 b"/CreationDate (D:20240312101500+05'30') >>",
]
body = b"%PDF-1.4\n"
offsets = []
for i, o in enumerate(objs, 1):
    offsets.append(len(body))
    body += str(i).encode() + b" 0 obj\n" + o + b"\nendobj\n"
xref = len(body)
body += b"xref\n0 " + str(len(objs)+1).encode() + b"\n0000000000 65535 f \n"
for off in offsets:
    body += ("%010d 00000 n \n" % off).encode()
body += b"trailer\n<< /Size " + str(len(objs)+1).encode() + b" /Root 1 0 R /Info 6 0 R >>\nstartxref\n" + str(xref).encode() + b"\n%%EOF\n"
open(out, "wb").write(body)
PYEOF
  cat > "$DEV/index.html" <<'EOF'
<!DOCTYPE html>
<html><head><title>Tealbrook STAGING</title></head>
<body>
<h1>Tealbrook Customer Portal - STAGING</h1>
<p>Build 4.7.1-rc2. Internal testing only, do not share this link.</p>
<p>Build server: http://jenkins.tealbrook.lab:8080</p>
</body></html>
EOF
  cat > /etc/apache2/sites-available/tealbrook.conf <<EOF
ServerTokens Full
ServerSignature On

<VirtualHost *:80>
    ServerName www.${DOMAIN}
    ServerAlias ${DOMAIN} portal.${DOMAIN} careers.${DOMAIN} ${TARGET_IP}
    DocumentRoot ${WEB}
    Header always set X-Powered-By "TealCMS 3.2"
    <Directory ${WEB}>
        Options -Indexes
        Require all granted
    </Directory>
    <Directory ${WEB}/internal-docs>
        Options +Indexes
    </Directory>
</VirtualHost>

<VirtualHost *:80>
    ServerName dev.${DOMAIN}
    DocumentRoot ${DEV}
    Header always set X-Powered-By "TealCMS 3.3-beta"
    <Directory ${DEV}>
        Require all granted
    </Directory>
</VirtualHost>
EOF
  a2dissite 000-default >/dev/null
  a2ensite tealbrook >/dev/null
  sed -i 's/^ServerTokens .*/ServerTokens Full/; s/^ServerSignature .*/ServerSignature On/' /etc/apache2/conf-available/security.conf
  systemctl enable apache2; systemctl restart apache2

  mkdir -p /opt/labwhois
  cat > /opt/labwhois/whoisd.py <<'PYEOF'
#!/usr/bin/env python3
import socketserver

DOMAIN_RECORD = """Domain Name: TEALBROOK.LAB
Registry Domain ID: LAB-0042117
Registrar: Lab Domains Registry Pvt. Ltd.
Registrar Abuse Contact Email: abuse@labdomains.example
Creation Date: 2014-06-12T09:31:00Z
Registry Expiry Date: 2031-06-12T09:31:00Z
Domain Status: clientTransferProhibited
Registrant Organization: Tealbrook Logistics Pvt. Ltd.
Registrant State/Province: Tamil Nadu
Registrant Country: IN
Admin Name: Kunal Shah
Admin Email: domains@tealbrook.lab
Admin Phone: +91.4455500178
Tech Name: Farhan Qureshi
Tech Email: noc@tealbrook.lab
Name Server: NS1.TEALBROOK.LAB
Name Server: NS2.TEALBROOK.LAB
DNSSEC: unsigned
>>> Last update of WHOIS database: 2025-10-01T00:00:00Z <<<
"""

NET_RECORD = """NetRange:       10.10.20.0 - 10.10.20.255
CIDR:           10.10.20.0/24
NetName:        TEALBROOK-NET
NetType:        Assigned
Organization:   Tealbrook Logistics Pvt. Ltd. (TBL-12)
RegDate:        2014-07-01
OrgAbuseEmail:  noc@tealbrook.lab
"""

class H(socketserver.StreamRequestHandler):
    def handle(self):
        q = self.rfile.readline(512).decode(errors="ignore").strip().lower()
        if q in ("tealbrook.lab", "www.tealbrook.lab"):
            r = DOMAIN_RECORD
        elif q.startswith("10.10.20."):
            r = NET_RECORD
        else:
            r = "No match for \"%s\".\n" % q
        self.wfile.write(r.encode())

class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

if __name__ == "__main__":
    S(("0.0.0.0", 43), H).serve_forever()
PYEOF
  chmod +x /opt/labwhois/whoisd.py
  cat > /etc/systemd/system/labwhois.service <<'EOF'
[Unit]
Description=Lab Whois service (tealbrook.lab)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/labwhois/whoisd.py
Restart=always

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now labwhois
  echo "[m02] target ready: DNS(53), HTTP(80), Whois(43) on ${TARGET_IP}"
}

m03_app01 () {
  hostnamectl set-hostname app01
  apt-get install -y openssh-server apache2 vsftpd snmpd python3 iptables >/dev/null 2>&1 || true
  ufw_off
  cat > /var/www/html/index.html <<'EOF'
<!DOCTYPE html>
<html><head><title>app01 - Tealbrook internal apps</title></head>
<body><h1>app01</h1><p>Tealbrook internal applications server.</p></body></html>
EOF
  systemctl enable --now apache2
  sed -i 's/^#\?ftpd_banner=.*//' /etc/vsftpd.conf
  echo "ftpd_banner=Tealbrook File Drop - authorised users only" >> /etc/vsftpd.conf
  sed -i 's/^anonymous_enable=.*/anonymous_enable=NO/' /etc/vsftpd.conf
  systemctl enable vsftpd; systemctl restart vsftpd
  cat > /etc/snmp/snmpd.conf <<'EOF'
agentaddress udp:161
rocommunity public 10.10.30.0/24
sysLocation  Tealbrook Chennai - Server Room 2
sysContact   noc@tealbrook.lab
EOF
  systemctl enable snmpd; systemctl restart snmpd
  mkdir -p /opt/lab
  cat > /opt/lab/tealtrack.py <<'PYEOF'
#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def version_string(self):
        return "TealTrack/1.4"
    def do_GET(self):
        body = b"<html><body><h1>TealTrack shipment tracker</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
    def log_message(self, *a):
        pass

HTTPServer(("0.0.0.0", 8080), H).serve_forever()
PYEOF
  cat > /opt/lab/admin9000.py <<'PYEOF'
#!/usr/bin/env python3
import socketserver

BANNER = (b"TB-ADMIN console v2\r\n"
          b"Access granted from trusted DNS port.\r\n"
          b"FLAG{source_port_53_is_trusted}\r\n")

class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(BANNER)

class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

S(("0.0.0.0", 9000), H).serve_forever()
PYEOF
  local svc
  for svc in tealtrack admin9000; do
cat > /etc/systemd/system/lab-${svc}.service <<EOF
[Unit]
Description=Lab service ${svc}
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/lab/${svc}.py
Restart=always

[Install]
WantedBy=multi-user.target
EOF
  done
  cat > /usr/local/sbin/lab-firewall.sh <<'EOF'
#!/bin/sh
iptables -w -F INPUT
iptables -w -A INPUT -p tcp --dport 8443 -j DROP
iptables -w -A INPUT -p tcp --dport 9000 --sport 53 -j ACCEPT
iptables -w -A INPUT -p tcp --dport 9000 -j DROP
EOF
  chmod +x /usr/local/sbin/lab-firewall.sh
  cat > /etc/systemd/system/lab-firewall.service <<'EOF'
[Unit]
Description=Lab firewall rules for Module 03
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lab-firewall.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now lab-firewall lab-tealtrack lab-admin9000
  systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd
  echo "[m03 app01] TCP 21,22,80,8080 open | 8443,9000 filtered | UDP 161 open"
}

m03_db01 () {
  hostnamectl set-hostname db01
  apt-get install -y openssh-server postgresql iptables >/dev/null 2>&1 || true
  ufw_off
  local PGCONF PGHBA
  PGCONF=$(ls /etc/postgresql/*/main/postgresql.conf | head -1)
  PGHBA=$(dirname "$PGCONF")/pg_hba.conf
  sed -i "s/^#\?listen_addresses.*/listen_addresses = '*'/" "$PGCONF"
  grep -q "10.10.30.0/24" "$PGHBA" || echo "host all all 10.10.30.0/24 scram-sha-256" >> "$PGHBA"
  systemctl enable postgresql; systemctl restart postgresql
  cat > /usr/local/sbin/lab-firewall.sh <<'EOF'
#!/bin/sh
iptables -w -F INPUT
iptables -w -A INPUT -p icmp --icmp-type echo-request -j DROP
iptables -w -A INPUT -p icmp --icmp-type timestamp-request -j DROP
iptables -w -A INPUT -p icmp --icmp-type address-mask-request -j DROP
EOF
  chmod +x /usr/local/sbin/lab-firewall.sh
  cat > /etc/systemd/system/lab-firewall.service <<'EOF'
[Unit]
Description=Lab firewall rules for Module 03 (no ping)
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lab-firewall.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now lab-firewall
  systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd
  echo "[m03 db01] TCP 22,5432 open | ICMP echo/timestamp dropped"
}

m04_app01 () {
  hostnamectl set-hostname app01
  echo "postfix postfix/main_mailer_type select Local only" | debconf-set-selections
  echo "postfix postfix/mailname string app01.tealbrook.lab" | debconf-set-selections
  apt-get install -y openssh-server snmpd nfs-kernel-server rpcbind postfix python3 >/dev/null 2>&1 || true
  apt-get install -y ntpsec >/dev/null 2>&1 || apt-get install -y ntp >/dev/null 2>&1 || true
  ufw_off
  systemctl disable --now lab-firewall 2>/dev/null || true
  iptables -F INPUT 2>/dev/null || true
  local u
  for u in kunal farhan deepak; do id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"; done
  mkdir -p /opt/lab
  cat > /opt/lab/sync_agent.py <<'PYEOF'
#!/usr/bin/env python3
# Pretend backup sync agent for the lab. It just sleeps.
import time
while True:
    time.sleep(3600)
PYEOF
  cat > /etc/systemd/system/lab-sync-agent.service <<'EOF'
[Unit]
Description=Tealbrook backup sync agent (lab)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/lab/sync_agent.py --user svc_backup --password Backup#2025! --target 10.10.30.30
Restart=always

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/snmp/snmpd.conf <<'EOF'
agentaddress udp:161
rocommunity tb-monitor 10.10.30.0/24
sysLocation  Tealbrook Chennai - Server Room 2, Rack B
sysContact   Farhan Qureshi <farhan.qureshi@tealbrook.lab>
sysName      app01.tealbrook.lab
EOF
  mkdir -p /srv/backups
  cat > /srv/backups/backup_readme.txt <<'EOF'
Tealbrook nightly backups
- db01 PostgreSQL dump runs at 01:30 and lands here as db01_YYYYMMDD.sql.gz
- Retention: 14 days
FLAG{nfs_exports_are_not_secret}
EOF
  chmod 777 /srv/backups
  grep -q "^/srv/backups" /etc/exports || \
    echo "/srv/backups 10.10.30.0/24(rw,sync,no_subtree_check,no_root_squash)" >> /etc/exports
  exportfs -ra
  postconf -e "inet_interfaces = all"
  postconf -e "inet_protocols = ipv4"
  postconf -e "myhostname = app01.tealbrook.lab"
  postconf -e "mydestination = app01.tealbrook.lab, app01, localhost"
  postconf -e 'smtpd_banner = $myhostname ESMTP Tealbrook Mail Relay'
  postconf -e "disable_vrfy_command = no"
  postconf -e "mynetworks = 127.0.0.0/8"
  newaliases
  local f
  for f in /etc/ntpsec/ntp.conf /etc/ntp.conf; do
    if [ -f "$f" ]; then
      sed -i 's/\bnoquery\b//g' "$f"
      grep -q "^restrict 10.10.30.0" "$f" || echo "restrict 10.10.30.0 mask 255.255.255.0 nomodify notrap" >> "$f"
    fi
  done
  systemctl daemon-reload
  systemctl enable --now lab-sync-agent
  systemctl enable snmpd && systemctl restart snmpd
  systemctl enable rpcbind nfs-server && systemctl restart rpcbind nfs-server
  systemctl enable postfix && systemctl restart postfix
  (systemctl enable ntpsec && systemctl restart ntpsec) 2>/dev/null || \
    (systemctl enable ntp && systemctl restart ntp)
  systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd
  echo "[m04 app01] SSH 22, SMTP 25, RPC 111, NFS 2049, SNMP 161/udp, NTP 123/udp"
}

m05_legacy01 () {
  hostnamectl set-hostname legacy01
  apt-get install -y apache2 python3 >/dev/null 2>&1 || true
  ufw_off
  sed -i 's/^ServerTokens.*/ServerTokens Full/'      /etc/apache2/conf-available/security.conf
  sed -i 's/^ServerSignature.*/ServerSignature On/'  /etc/apache2/conf-available/security.conf
  grep -q "TraceEnable" /etc/apache2/apache2.conf || echo "TraceEnable On" >> /etc/apache2/apache2.conf
  a2enmod headers >/dev/null 2>&1 || true
  local WEB=/var/www/html
  rm -f "$WEB"/index.html
  cat > "$WEB/index.html" <<'EOF'
<!DOCTYPE html>
<html><head><title>Tealbrook Legacy Portal</title>
<!-- Portal build 2.1.4 - TODO: upgrade, this box is years behind -->
</head>
<body>
<h1>Tealbrook Logistics - Legacy Staff Portal</h1>
<p>This is the old staff portal. It is due for retirement.</p>
<p><a href="/admin/">Admin</a> | <a href="/backup/">Backups</a> | <a href="/phpinfo.php">Server info</a></p>
</body></html>
EOF
  cat > "$WEB/robots.txt" <<'EOF'
User-agent: *
Disallow: /admin/
Disallow: /backup/
Disallow: /old-config/
EOF
  mkdir -p "$WEB/backup" "$WEB/admin" "$WEB/old-config"
  cat > /etc/apache2/conf-available/lab-dirs.conf <<'EOF'
<Directory /var/www/html/backup>
    Options +Indexes
    Require all granted
</Directory>
EOF
  a2enconf lab-dirs >/dev/null
  echo "db_user=portal; db_pass=Portal#2019; host=10.10.30.20" > "$WEB/old-config/db.conf.bak"
  echo "Backup archive placeholder. Nightly dump goes here." > "$WEB/backup/README.txt"
  cat > "$WEB/admin/index.html" <<'EOF'
<html><body><h1>Admin login</h1>
<form><input name=user placeholder=username><input name=pass type=password>
<button>Log in</button></form>
<!-- default creds admin / admin still work, FLAG{change_default_admin_creds} -->
</body></html>
EOF
  cat > "$WEB/phpinfo.php" <<'EOF'
<html><body>
<h1>PHP Version 5.4.45</h1>
<table border=1>
<tr><td>System</td><td>Linux legacy01 (lab)</td></tr>
<tr><td>Server API</td><td>Apache 2.2.22 (lab banner)</td></tr>
<tr><td>Loaded Modules</td><td>mod_ssl/2.2.22 OpenSSL/1.0.1 (lab banner)</td></tr>
</table>
<p>FLAG{phpinfo_leaks_server_internals}</p>
</body></html>
EOF
  cat > /etc/apache2/conf-available/lab-php.conf <<'EOF'
<FilesMatch "\.php$">
    SetHandler None
    ForceType text/html
</FilesMatch>
EOF
  a2enconf lab-php >/dev/null
  mkdir -p /opt/lab
  cat > /opt/lab/legacy_ftp_banner.py <<'PYEOF'
#!/usr/bin/env python3
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"220 ProFTPD 1.3.3c Server (Tealbrook Legacy FTP) [10.10.30.40]\r\n")
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
S(("0.0.0.0", 21), H).serve_forever()
PYEOF
  cat > /etc/systemd/system/lab-ftpbanner.service <<'EOF'
[Unit]
Description=Lab legacy FTP banner
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/lab/legacy_ftp_banner.py
Restart=always
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now lab-ftpbanner
  systemctl enable apache2; systemctl restart apache2
  echo "[m05 legacy01] HTTP 80 (exposed banners, TRACE, dir listing, robots leaks), fake FTP banner 21"
}

m08_victim01 () {
  hostnamectl set-hostname victim01
  apt-get install -y curl ftp dnsutils >/dev/null 2>&1 || true
  local APP01="10.10.30.10" DC="10.10.30.30"
  mkdir -p /opt/lab
  cat > /opt/lab/office_traffic.sh <<EOF
#!/usr/bin/env bash
while true; do
  curl -s --max-time 8 "ftp://ftpuser:ClearFtp2025@${APP01}/" >/dev/null 2>&1 || true
  curl -s --max-time 8 "http://${APP01}/login" \
       --data "username=mwilson&password=OfficeWeb2025" >/dev/null 2>&1 || true
  nslookup intranet.tealbrook.lab ${DC} >/dev/null 2>&1 || true
  sleep 45
done
EOF
  chmod +x /opt/lab/office_traffic.sh
  cat > /etc/systemd/system/lab-office-traffic.service <<'EOF'
[Unit]
Description=Lab cleartext office traffic generator (victim01)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/lab/office_traffic.sh
Restart=always

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now lab-office-traffic
  echo "[m08 victim01] cleartext FTP (ftpuser/ClearFtp2025) + HTTP (mwilson/OfficeWeb2025) to app01 every ~45s"
}

m09_app01 () {
  hostnamectl set-hostname app01
  apt-get install -y postfix >/dev/null 2>&1 || true
  postconf -e "myhostname = mail.tealbrook.lab"
  postconf -e "mydomain = tealbrook.lab"
  postconf -e "myorigin = \$mydomain"
  postconf -e "inet_interfaces = all"
  postconf -e "mynetworks = 10.10.30.0/24 127.0.0.0/8"
  postconf -e "home_mailbox = Maildir/"
  postconf -e "smtpd_relay_restrictions = permit_mynetworks reject_unauth_destination"
  id john.carter >/dev/null 2>&1 || useradd -m -s /bin/bash john.carter
  echo 'john.carter:LabUser#2025' | chpasswd
  mkdir -p /home/john.carter/Maildir/{cur,new,tmp}
  chown -R john.carter:john.carter /home/john.carter/Maildir
  local WEBROOT=/var/www/html
  mkdir -p "$WEBROOT/portal"
  cat > "$WEBROOT/portal/index.html" <<'HTML'
<!doctype html><html><head><meta charset="utf-8">
<title>Tealbrook Logistics — Staff Portal</title>
<style>body{font-family:sans-serif;background:#0d3b3b;color:#eee;text-align:center;padding-top:8%}
.card{background:#fff;color:#222;max-width:340px;margin:auto;padding:28px;border-radius:8px}
input{width:90%;padding:9px;margin:6px 0}button{padding:9px 22px;background:#0d3b3b;color:#fff;border:0;border-radius:4px}</style>
</head><body>
<div class="card"><h2>Tealbrook Staff Portal</h2>
<form method="POST" action="/portal/login">
<input name="username" placeholder="Username"><br>
<input name="password" type="password" placeholder="Password"><br>
<button type="submit">Sign in</button></form></div>
</body></html>
HTML
  systemctl enable apache2 2>/dev/null || true
  systemctl restart apache2 2>/dev/null || true
  systemctl restart postfix
  echo "[m09 app01] mail relay + /portal + john.carter mailbox ready"
}

m09_victim01 () {
  hostnamectl set-hostname victim01
  if have_art m09 victim-agent.py; then
    install -D -m 755 "${ART}/m09/victim-agent.py" /opt/lab/victim-agent.py
    cat > /etc/systemd/system/lab-victim-agent.service <<'EOF'
[Unit]
Description=Module 09 victim auto-click agent
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/lab/victim-agent.py
Restart=always
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now lab-victim-agent
    echo "[m09 victim01] auto-click agent running"
  fi
}

m10_app01 () {
  hostnamectl set-hostname app01
  apt-get install -y apache2 >/dev/null 2>&1 || true
  a2dismod mpm_event mpm_worker 2>/dev/null || true
  a2enmod mpm_prefork
  cat > /etc/apache2/mods-available/mpm_prefork.conf <<'CONF'
<IfModule mpm_prefork_module>
    StartServers            5
    MinSpareServers         5
    MaxSpareServers        10
    ServerLimit            50
    MaxRequestWorkers      50
    MaxConnectionsPerChild  0
</IfModule>
CONF
  a2dismod reqtimeout 2>/dev/null || true
  cat > /var/www/html/index.html <<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title>Tealbrook Logistics — Shipment Tracking</title></head>
<body style="font-family:sans-serif;max-width:600px;margin:40px auto">
<h2>Tealbrook Logistics — Shipment Tracking Portal</h2>
<p>Enter a tracking number to see your shipment status.</p>
<form><input placeholder="Tracking number"><button>Track</button></form>
</body></html>
HTML
  systemctl enable apache2; systemctl restart apache2
  sysctl -w net.ipv4.tcp_syncookies=0
  sysctl -w net.ipv4.tcp_max_syn_backlog=128
  echo "[m10 app01] weakened DoS baseline ready (SYN cookies off, small worker pool, reqtimeout off)"
}

m11_app01 () {
  hostnamectl set-hostname app01
  if have_art m11 portal_app.py; then
    install -D -m 644 "${ART}/m11/portal_app.py" /opt/tbportal/portal_app.py
    cat > /etc/systemd/system/tbportal.service <<'UNIT'
[Unit]
Description=Tealbrook Staff Portal (INSECURE lab app - Module 11)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/tbportal/portal_app.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now tbportal.service
    echo "[m11 app01] insecure session portal up on :8080"
  fi
}

m12_app01 () {
  hostnamectl set-hostname app01
  local IFACE="${IFACE:-eth0}"
  apt-get install -y suricata >/dev/null 2>&1 || true
  mkdir -p /etc/suricata/rules /var/log/suricata
  cat > /etc/suricata/rules/tealbrook.rules <<'RULES'
alert tcp any any -> $HOME_NET 80 (msg:"TEALBROOK web attack - /etc/passwd access"; content:"/etc/passwd"; sid:1000020; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"TEALBROOK possible port scan"; flags:S; threshold:type both,track by_src,count 20,seconds 5; sid:1000021; rev:1;)
RULES
  cat > /etc/systemd/system/tb-suricata.service <<UNIT
[Unit]
Description=Tealbrook lab Suricata IDS (Module 12)
After=network.target
[Service]
ExecStart=/usr/bin/suricata -i ${IFACE} -S /etc/suricata/rules/tealbrook.rules -l /var/log/suricata
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
  if have_art m12 trap_services.py; then
    install -D -m 644 "${ART}/m12/trap_services.py" /opt/tbtrap/trap_services.py
    cat > /etc/systemd/system/tb-trap.service <<'UNIT'
[Unit]
Description=Tealbrook lab trap services (Module 12)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/tbtrap/trap_services.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
  fi
  iptables -F
  iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  iptables -A INPUT -i lo -j ACCEPT
  iptables -A INPUT -p tcp --sport 53 -j ACCEPT
  iptables -A INPUT -p tcp --dport 9090 -m state --state NEW -j DROP
  systemctl daemon-reload
  systemctl enable --now tb-suricata.service 2>/dev/null || true
  systemctl enable --now tb-trap.service 2>/dev/null || true
  echo "[m12 app01] IDS + firewall + trap services up on ${IFACE}"
}

m13_legacy01 () {
  hostnamectl set-hostname legacy01
  local BASE=/opt/tbweb
  mkdir -p "$BASE/pages" "$BASE/secret" "$BASE/backup"
  cat > "$BASE/pages/welcome.txt" <<'TXT'
Welcome to the Tealbrook legacy intranet. This system is scheduled for decommission.
TXT
  echo "FLAG{directory_traversal_escapes_webroot}" > "$BASE/secret/flag_traversal.txt"
  cat > "$BASE/backup/site.conf.bak" <<'TXT'
# Legacy intranet backup config (DO NOT LEAVE IN WEBROOT)
ServerName intranet.tealbrook.lab
# Admin console login
AdminUser wadmin
# (password rotated - see password manager)
TXT
  if have_art m13 legacyweb.py; then
    install -D -m 644 "${ART}/m13/legacyweb.py" "$BASE/legacyweb.py"
    cat > /etc/systemd/system/tb-legacyweb.service <<'UNIT'
[Unit]
Description=Tealbrook LegacyStack web server (INSECURE lab app - Module 13)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/tbweb/legacyweb.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now tb-legacyweb.service
    echo "[m13 legacy01] LegacyStack web up on :80"
  fi
}

m14_app01 () {
  hostnamectl set-hostname app01
  local BASE=/opt/webapp2
  mkdir -p "$BASE"
  echo "FLAG{command_injection_runs_shell}" > "$BASE/flag_cmdi.txt"
  if have_art m14 webapp2.py; then
    install -D -m 644 "${ART}/m14/webapp2.py" "$BASE/webapp2.py"
    cat > /etc/systemd/system/tb-webapp2.service <<'UNIT'
[Unit]
Description=Tealbrook Customer Portal v2 (INSECURE lab app - Module 14)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/webapp2/webapp2.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now tb-webapp2.service
    echo "[m14 app01] vulnerable web app up on :8088"
  fi
}

m15_app01 () {
  hostnamectl set-hostname app01
  local BASE=/opt/sqliapp
  mkdir -p "$BASE"
  if have_art m15 sqliapp.py; then
    install -D -m 644 "${ART}/m15/sqliapp.py" "$BASE/sqliapp.py"
    rm -f "$BASE/portal.db"
    cat > /etc/systemd/system/tb-sqliapp.service <<'UNIT'
[Unit]
Description=Tealbrook Vendor Portal (INSECURE SQLi lab app - Module 15)
After=network.target
[Service]
Environment=SQLI_DB=/opt/sqliapp/portal.db
ExecStart=/usr/bin/python3 /opt/sqliapp/sqliapp.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now tb-sqliapp.service
    echo "[m15 app01] SQLi vendor portal up on :8090"
  fi
}

m18_app01 () {
  hostnamectl set-hostname app01
  local BASE=/opt/iot-ot
  mkdir -p "$BASE"
  local ok=1
  have_art m18 iot_device.py || ok=0
  have_art m18 plc_sim.py || ok=0
  if [ "$ok" -eq 1 ]; then
    install -D -m 644 "${ART}/m18/iot_device.py" "$BASE/iot_device.py"
    install -D -m 644 "${ART}/m18/plc_sim.py"    "$BASE/plc_sim.py"
    cat > /etc/systemd/system/tb-iot.service <<'UNIT'
[Unit]
Description=Tealbrook SmartCam IoT simulator (Module 18)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/iot-ot/iot_device.py 2323
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    cat > /etc/systemd/system/tb-plc.service <<'UNIT'
[Unit]
Description=Tealbrook PLC Modbus/TCP simulator (Module 18)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/iot-ot/plc_sim.py 502
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now tb-iot.service tb-plc.service
    echo "[m18 app01] IoT :2323 + PLC/Modbus :502 up"
  fi
}

m19_app01 () {
  hostnamectl set-hostname app01
  local BASE=/opt/cloud-sim
  mkdir -p "$BASE"
  if have_art m19 cloud_sim.py; then
    install -D -m 644 "${ART}/m19/cloud_sim.py" "$BASE/cloud_sim.py"
    cat > /etc/systemd/system/tb-cloud.service <<'UNIT'
[Unit]
Description=Tealbrook cloud simulators (S3 + SSRF web app + IMDS) (Module 19)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/cloud-sim/cloud_sim.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now tb-cloud.service
    echo "[m19 app01] mock cloud S3/SSRF/IMDS up"
  fi
}

# =====================================================================
#  ACTIVATE dispatcher
# =====================================================================
do_activate () {
  need_root
  local mod="$1" role="${2:-}"
  deactivate_all
  case "$mod" in
    m02) m02_m02target ;;
    m03) case "$role" in app01) m03_app01 ;; db01) m03_db01 ;;
           *) echo "m03 needs a role: app01 | db01"; exit 2 ;; esac ;;
    m04) m04_app01 ;;
    m05) m05_legacy01 ;;
    m08) m08_victim01 ;;
    m09) case "$role" in app01) m09_app01 ;; victim01) m09_victim01 ;;
           *) echo "m09 needs a role: app01 | victim01"; exit 2 ;; esac ;;
    m10) m10_app01 ;;
    m11) m11_app01 ;;
    m12) m12_app01 ;;
    m13) m13_legacy01 ;;
    m14) m14_app01 ;;
    m15) m15_app01 ;;
    m18) m18_app01 ;;
    m19) m19_app01 ;;
    *) echo "Unknown module '$mod'. See the matrix at the top of this file."; exit 2 ;;
  esac
  echo "[activate] $mod ${role} applied."
}

# =====================================================================
#  Main
# =====================================================================
case "${1:-}" in
  --build)    do_build ;;
  --activate) shift; [ $# -ge 1 ] || { echo "usage: --activate <module> [role]"; exit 2; }; do_activate "$@" ;;
  *) sed -n '2,60p' "$0"; echo; echo "usage: $0 --build | --activate <module> [role]"; exit 1 ;;
esac
