#!/usr/bin/env python3
"""
PBX Manager - Gestion interactive des utilisateurs PJSIP
- Détection automatique de l'IP locale du système
- Création automatique des fichiers de configuration s'ils n'existent pas
- Affiche les utilisateurs avec coloration (vert=en ligne, rouge=hors ligne)
- Ajouter / supprimer un utilisateur en mode input
- Fonctionne 100% en local / hors ligne
"""

import os
import re
import socket
import subprocess
import sys

# ==================== CONFIG ====================
PJSIP_CONF = "/etc/asterisk/pjsip.conf"
EXTENSIONS_CONF = "/etc/asterisk/extensions.conf"
ASTERISK_CONF = "/etc/asterisk/asterisk.conf"
ASTERISK_CLI = "asterisk -rx"
PREFERRED_IFACE = "enp0s3"

# Couleurs ANSI
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BLUE = "\033[94m"
BOLD = "\033[1m"
RESET = "\033[0m"


# ==================== UTILITAIRES ====================
def run(cmd, check=False):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(r.stderr)
    return r.stdout.strip()


def is_root():
    return os.geteuid() == 0


def read_file(path):
    if not os.path.exists(path):
        return ""
    with open(path, "r") as f:
        return f.read()


def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(content)
    os.chmod(path, 0o640)


# ==================== DÉTECTION IP ====================
def detect_ip():
    try:
        out = run(f"ip -4 -o addr show dev {PREFERRED_IFACE}")
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", out)
        if m:
            return m.group(1), PREFERRED_IFACE
    except Exception:
        pass
    try:
        out = run("ip -4 -o addr show scope global")
        for line in out.splitlines():
            m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/", line)
            if m and m.group(1) != "lo":
                return m.group(2), m.group(1)
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        if not ip.startswith("127."):
            return ip, "?"
    except Exception:
        pass
    return "127.0.0.1", "lo"


# ==================== CRÉATION AUTO DES CONFIGS ====================
def ensure_configs():
    """
    Crée pjsip.conf, extensions.conf et asterisk.conf s'ils n'existent pas.
    Si le dossier /etc/asterisk n'existe pas, il est créé.
    """
    os.makedirs("/etc/asterisk", exist_ok=True)
    ip, _ = detect_ip()

    # --- pjsip.conf ---
    if not os.path.exists(PJSIP_CONF) or os.path.getsize(PJSIP_CONF) == 0:
        base = f"""; pjsip.conf - généré automatiquement
; Transport UDP local (hors ligne)
[transport-udp]
type=transport
protocol=udp
bind=0.0.0.0:5060
external_media_address={ip}
external_signaling_address={ip}
local_net=10.0.0.0/8
local_net=192.168.0.0/16
srv_lookups=no

; Global
[global]
type=global
max_concurrent_calls=256
taskprocessor_overload_trigger=pjsip_only
srv_lookups=no

; Threadpool
[system]
type=system
threadpool_initial_size=20
threadpool_auto_increment=5
threadpool_idle_timeout=120
threadpool_max_size=100
"""
        write_file(PJSIP_CONF, base)
        print(f"{YELLOW}[INFO] {PJSIP_CONF} créé automatiquement.{RESET}")

    # --- extensions.conf ---
    if not os.path.exists(EXTENSIONS_CONF) or os.path.getsize(EXTENSIONS_CONF) == 0:
        base = """; extensions.conf - généré automatiquement
[from-internal]
exten => _X.,1,Hangup()
"""
        write_file(EXTENSIONS_CONF, base)
        print(f"{YELLOW}[INFO] {EXTENSIONS_CONF} créé automatiquement.{RESET}")

    # --- asterisk.conf ---
    if not os.path.exists(ASTERISK_CONF) or os.path.getsize(ASTERISK_CONF) == 0:
        base = """; asterisk.conf - généré automatiquement
[directories]
astetcdir => /etc/asterisk
astmoddir => /usr/lib/asterisk/modules
astvarlibdir => /var/lib/asterisk
astdbdir => /var/lib/asterisk
astkeydir => /var/lib/asterisk
astdatadir => /usr/share/asterisk
astagidir => /usr/share/asterisk/agi-bin
astspooldir => /var/spool/asterisk
astrundir => /var/run/asterisk
astlogdir => /var/log/asterisk
astsbindir => /usr/sbin

[options]
maxcalls=256
"""
        write_file(ASTERISK_CONF, base)
        print(f"{YELLOW}[INFO] {ASTERISK_CONF} créé automatiquement.{RESET}")


# ==================== PARSING pjsip.conf ====================
def parse_users():
    content = read_file(PJSIP_CONF)
    sections = {}
    current = None
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            current = m.group(1)
            sections.setdefault(current, [])
            continue
        if current and "=" in line:
            k, v = line.split("=", 1)
            sections[current].append((k.strip(), v.strip()))

    users = {}
    for sec_name, kv in sections.items():
        d = dict(kv)
        if d.get("type") == "endpoint":
            auth = d.get("auth", "")
            if auth.startswith("auth-"):
                ext = sec_name
                pw = ""
                for k, v in sections.get(auth, []):
                    if k == "password":
                        pw = v
                        break
                callerid = d.get("callerid", "")
                name = ""
                if callerid:
                    mm = re.match(r'^"?([^"<]+)"?\s*<', callerid)
                    if mm:
                        name = mm.group(1).strip()
                users[ext] = {
                    "ext": ext,
                    "name": name or ext,
                    "password": pw,
                    "context": d.get("context", "from-internal"),
                }
    return users


# ==================== ÉTAT EN LIGNE / HORS LIGNE ====================
def get_online_status():
    out = run(f"{ASTERISK_CLI} 'pjsip show endpoints'")
    status = {}
    for line in out.splitlines():
        m = re.search(r"Endpoint:\s+(\d+)/\d+", line)
        if m:
            status.setdefault(m.group(1), False)
        mc = re.search(r"Contact:\s+(\d+)/\S+\s+(Avail|NonQual|Unavail|Unknown)", line)
        if mc:
            if mc.group(2) in ("Avail", "NonQual"):
                status[mc.group(1)] = True
    return status


# ==================== TABLEAU DE BORD ====================
def print_dashboard():
    ip, iface = detect_ip()
    print(f"\n{BOLD}{CYAN}╔══════════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║              PBX MANAGER - TABLEAU DE BORD           ║{RESET}")
    print(f"{BOLD}{CYAN}╠══════════════════════════════════════════════════════╣{RESET}")
    print(f"{BOLD}{CYAN}║{RESET}  IP du serveur : {GREEN}{ip:<36}{RESET}{BOLD}{CYAN}║{RESET}")
    print(f"{BOLD}{CYAN}║{RESET}  Interface     : {GREEN}{iface:<36}{RESET}{BOLD}{CYAN}║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════════════════╝{RESET}")


# ==================== AFFICHAGE ====================
def show_users():
    users = parse_users()
    status = get_online_status()
    print_dashboard()
    if not users:
        print(f"{YELLOW}Aucun utilisateur configuré.{RESET}")
        return
    print(f"\n{BOLD}{'N°':<8}{'Nom':<20}{'Mot de passe':<20}{'État':<12}{RESET}")
    print("-" * 62)
    for ext, info in sorted(users.items(), key=lambda x: x[0]):
        online = status.get(ext, False)
        color = GREEN if online else RED
        state = "EN LIGNE" if online else "HORS LIGNE"
        print(f"{color}{ext:<8}{info['name']:<20}{info['password']:<20}{state:<12}{RESET}")
    print("-" * 62)
    online_count = sum(1 for e in users if status.get(e, False))
    print(f"Total: {len(users)} | {GREEN}En ligne: {online_count}{RESET} | "
          f"{RED}Hors ligne: {len(users) - online_count}{RESET}\n")


# ==================== AJOUT ====================
def add_user():
    ext = input("Numéro de téléphone (ex: 6005) : ").strip()
    if not ext.isdigit():
        print(f"{RED}Le numéro doit être composé de chiffres.{RESET}")
        return
    name = input("Nom de l'utilisateur (ex: Alice) : ").strip()
    if not name:
        print(f"{RED}Le nom ne peut pas être vide.{RESET}")
        return
    pw = input("Mot de passe (ex: Pass6005!) : ").strip()
    if not pw:
        print(f"{RED}Le mot de passe ne peut pas être vide.{RESET}")
        return

    users = parse_users()
    if ext in users:
        print(f"{RED}Le numéro {ext} existe déjà.{RESET}")
        return

    block = f"""
; ===== Utilisateur {ext} ({name}) =====
[{ext}]
type=endpoint
context=from-internal
disallow=all
allow=ulaw
allow=alaw
auth=auth-{ext}
aors={ext}
callerid="{name}" <{ext}>
direct_media=no
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
dtmf_mode=rfc4733
srv_lookups=no

[auth-{ext}]
type=auth
auth_type=userpass
username={ext}
password={pw}

[{ext}]
type=aor
max_contacts=1
remove_existing=yes
qualify_frequency=60
"""
    with open(PJSIP_CONF, "a") as f:
        f.write(block)

    ext_line = f"exten => {ext},1,Dial(PJSIP/{ext},30)\n same => n,Hangup()\n"
    ext_content = read_file(EXTENSIONS_CONF)
    if "exten => _X.,1,Hangup()" in ext_content:
        ext_content = ext_content.replace(
            "exten => _X.,1,Hangup()",
            ext_line + "exten => _X.,1,Hangup()"
        )
    else:
        ext_content += "\n" + ext_line
    write_file(EXTENSIONS_CONF, ext_content)

    reload_asterisk()
    print(f"{GREEN}Utilisateur {ext} ({name}) ajouté avec succès.{RESET}")


# ==================== SUPPRESSION ====================
def delete_user():
    ext = input("Numéro de téléphone à supprimer (ex: 6005) : ").strip()
    users = parse_users()
    if ext not in users:
        print(f"{RED}L'utilisateur {ext} n'existe pas.{RESET}")
        return
    confirm = input(f"Confirmer la suppression de {ext} ({users[ext]['name']}) ? (o/n) : ").strip().lower()
    if confirm != "o":
        print("Annulé.")
        return

    content = read_file(PJSIP_CONF)
    pattern = re.compile(
        r"\n?; ===== Utilisateur " + re.escape(ext) + r".*?\n"
        r"(?:\[" + re.escape(ext) + r"\].*?)(?=\n\[|\Z)",
        re.DOTALL
    )
    new_content = pattern.sub("", content)
    if f"[auth-{ext}]" in new_content:
        new_content = re.sub(
            r"\n?\[auth-" + re.escape(ext) + r"\].*?(?=\n\[|\Z)",
            "", new_content, flags=re.DOTALL
        )
        new_content = re.sub(
            r"\n?\[" + re.escape(ext) + r"\].*?(?=\n\[|\Z)",
            "", new_content, flags=re.DOTALL
        )
    write_file(PJSIP_CONF, new_content)

    ext_content = read_file(EXTENSIONS_CONF)
    ext_content = re.sub(
        r"exten => " + re.escape(ext) + r",1,Dial\(PJSIP/" + re.escape(ext) + r",30\)\n same => n,Hangup\(\)\n?",
        "", ext_content
    )
    write_file(EXTENSIONS_CONF, ext_content)

    reload_asterisk()
    print(f"{GREEN}Utilisateur {ext} supprimé.{RESET}")


# ==================== RECHARGEMENT ====================
def reload_asterisk():
    run(f"{ASTERISK_CLI} 'core reload'")
    run(f"{ASTERISK_CLI} 'dialplan reload'")
    print(f"{CYAN}Configuration rechargée.{RESET}")


# ==================== MENU ====================
def menu():
    while True:
        print_dashboard()
        print(f"\n{BOLD}{CYAN}===== MENU ====={RESET}")
        print("1. Afficher les utilisateurs")
        print("2. Ajouter un utilisateur")
        print("3. Supprimer un utilisateur")
        print("4. Recharger la configuration")
        print("5. Quitter")
        choice = input(f"{BOLD}Choix : {RESET}").strip()
        if choice == "1":
            show_users()
        elif choice == "2":
            add_user()
        elif choice == "3":
            delete_user()
        elif choice == "4":
            reload_asterisk()
        elif choice == "5":
            print("Au revoir.")
            break
        else:
            print(f"{RED}Choix invalide.{RESET}")


if __name__ == "__main__":
    if not is_root():
        print(f"{RED}Ce script doit être exécuté en root : sudo python3 {sys.argv[0]}{RESET}")
        sys.exit(1)
    # Création automatique des fichiers de configuration s'ils n'existent pas
    ensure_configs()
    # Vérification que Asterisk est bien installé (commande disponible)
    if subprocess.run("which asterisk", shell=True, capture_output=True).returncode != 0:
        print(f"{RED}La commande 'asterisk' est introuvable. Installez-le avec : sudo apt install asterisk{RESET}")
        sys.exit(1)
    menu()