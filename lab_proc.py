#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lab_proc.py - Lab automatisé : signaux et gestion des processus Linux.
Bibliothèque standard Python 3 uniquement (aucune installation, aucune compilation).
Durée : 1h45 maximum, puis rendu et nettoyage automatiques.

Commandes étudiant :
  init "Nom Prénom" ID    démarre le lab (génère un scénario unique, lance le chronomètre)
  demarrer N              lance les processus de la partie N (1 à 4)
  reponse CLE VALEUR      enregistre une réponse (3 essais maximum par clé)
  sonde                   preuve de la partie 1 (héritage d'environnement et de limites)
  synthese FICHIER        dépose synthese.txt (à refaire à la fin de CHAQUE partie)
  statut                  affiche l'avancement et le temps restant
  aide                    affiche le mémo des pièges fréquents
  terminer [--oui]        fin anticipée : rend le travail, arrête les processus, nettoie
  nettoyer [--oui] [--tout]
                          supprime les restes (processus, fichiers /tmp) ; --tout : aussi journal et réponses

Commandes enseignant :
  noter                   calcule la note finale /20, entièrement automatique (mot de passe requis)
                          hors ligne : LAB_DIR=/dossier/rendu python3 lab_proc.py noter
  noter-tous DOSSIER      note toute la classe depuis les rendu_<ID>.tar.gz de DOSSIER
                          (produit DOSSIER/classe.csv)
  hash-mdp MOTDEPASSE     affiche le hash à coller dans MDP_HASH
"""
import os
import sys
import json
import time
import fcntl
import shlex
import shutil
import hashlib
import getpass
import resource
import secrets
import signal
import subprocess
import re
import csv

# Hash SHA-256 du mot de passe enseignant (défaut : "enseignant").
# À CHANGER : python3 lab_proc.py hash-mdp VOTRE_MOT_DE_PASSE
MDP_HASH = "a608f391bff586bf0cd3fad5f7a2496d0b48c919db3c0c61b955206e3e97ed41"

DUREE_MAX_MIN = 105  # durée maximale du lab (1h45) : rendu automatique ensuite

# LAB_DIR permet de noter un dossier rendu par un étudiant, depuis la machine de l'enseignant.
HORS_LIGNE = "LAB_DIR" in os.environ
BASE = os.path.expanduser(os.environ.get("LAB_DIR", "~/lab_proc_avance"))
ETAT = os.path.join(BASE, ".etat.json")
JOURNAL = os.path.join(BASE, ".journal.jsonl")
REPONSES = os.path.join(BASE, ".reponses.json")
SYNTHESE = os.path.join(BASE, ".synthese.txt")
PREUVES = os.path.join(BASE, ".preuves")
PY = sys.executable
SCRIPT = os.path.abspath(__file__)

# clé -> processus (de etat["cibles"]) qui doit exister
STATIQUES = {
    "p1_token": "env", "p1_absente": "env", "p1_soft": "env", "p1_hard": "env", "p1_ppid": "env",
    "p2_pid": "calcul2", "p2_pgid": "calcul2",
    "p3_pid": "service", "p3_sigcgt": "service", "p3_sigcgt_tetu": "service",
    "p4_zombie": "famille", "p4_parent": "famille",
}
DYNAMIQUES = {"p3_compteur": "service", "p4_ppid_orphelin": "famille", "p4_nice": "famille"}
HEX = {"p3_sigcgt", "p3_sigcgt_tetu"}
ESSAIS_MAX = 3


# ----------------------------------------------------------------- utilitaires
def h(x):
    return hashlib.sha256(x.encode()).hexdigest()


def norm(v):
    return str(v).strip().lower()


def charger(chemin, defaut=None):
    try:
        with open(chemin, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return defaut


def sauver(chemin, obj):
    tmp = chemin + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, chemin)


def lire_proc(pid, nom):
    try:
        with open("/proc/%d/%s" % (pid, nom), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def lettre_etat(pid):
    """Lettre d'état brute (R, S, T, Z...) ; None si le processus n'existe plus."""
    s = lire_proc(pid, "stat")
    return s[s.rfind(")") + 2] if s else None


def etat_proc(pid):
    """Lettre d'état du processus ; None s'il n'existe plus ou est zombie."""
    lettre = lettre_etat(pid)
    return None if lettre in (None, "Z", "X") else lettre


def champ_stat(pid, idx):
    """Champ numérique de /proc/PID/stat après le nom : 1 = PPID, 16 = nice."""
    s = lire_proc(pid, "stat")
    if not s:
        return None
    try:
        return int(s[s.rfind(")") + 2:].split()[idx])
    except (IndexError, ValueError):
        return None


def masque(pid, nom):
    m = re.search(r"^%s:\s+([0-9a-fA-F]+)" % nom, lire_proc(pid, "status") or "", re.M)
    return m.group(1) if m else None


def enfants(ppid, attente=4.0):
    fin = time.time() + attente
    while time.time() < fin:
        for d in os.listdir("/proc"):
            if d.isdigit() and champ_stat(int(d), 1) == ppid:
                return int(d)
        time.sleep(0.1)
    return None


def somme_chiffres(s):
    return sum(int(c) for c in s if c.isdigit())


def attendre_fichiers(chemins, delai=4.0):
    fin = time.time() + delai
    while time.time() < fin:
        if all(os.path.exists(c) for c in chemins):
            return True
        time.sleep(0.1)
    return False


# ------------------------------------------------------------------- journal
def evt(nom, **kw):
    os.makedirs(BASE, exist_ok=True)
    with open(JOURNAL, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        lignes = f.read().splitlines()
        prev = h(lignes[-1]) if lignes else ""
        e = {"t": time.time(), "evt": nom, "prev": prev}
        e.update(kw)
        f.write(json.dumps(e, sort_keys=True) + "\n")
        fcntl.flock(f, fcntl.LOCK_UN)


def lire_journal():
    try:
        with open(JOURNAL, encoding="utf-8") as f:
            return [json.loads(l) for l in f.read().splitlines() if l.strip()]
    except (OSError, ValueError):
        return []


def chaine_valide():
    try:
        with open(JOURNAL, encoding="utf-8") as f:
            lignes = f.read().splitlines()
    except OSError:
        return True
    prev = ""
    for l in lignes:
        try:
            if json.loads(l).get("prev") != prev:
                return False
        except ValueError:
            return False
        prev = h(l)
    return True


def jusqua_fin(journal):
    """Les événements postérieurs à la fin du lab (rendu) ne comptent pas."""
    out = []
    for e in journal:
        out.append(e)
        if e["evt"] == "fin":
            break
    return out


def premier(journal, nom, apres=0.0, cond=None):
    for e in journal:
        if e["evt"] == nom and e["t"] >= apres and (cond is None or cond(e)):
            return e
    return None


# ------------------------------------------------------------ processus cibles
def cible(mode):
    """Programmes observés par les étudiants (lancés via : lab_proc.py _cible MODE)."""
    if mode == "env":
        while True:
            time.sleep(5)
    elif mode in ("calcul", "cpu"):
        x = 0
        while True:
            x += 1
    elif mode == "service":
        # Service coopératif : intercepte SIGHUP, SIGUSR1 et SIGTERM.
        chemin = sys.argv[3]
        cnt = {"usr1": 0, "hup": 0}
        file = []
        for nom in ("SIGUSR1", "SIGHUP", "SIGTERM"):
            signal.signal(getattr(signal, nom), lambda s, f, n=nom: file.append(n))

        def ecrire(extra):
            with open(chemin, "w") as fh:
                fh.write("pid=%d usr1=%d hup=%d %s\n" % (os.getpid(), cnt["usr1"], cnt["hup"], extra))

        ecrire("etat=pret")
        while True:
            time.sleep(0.2)
            while file:  # le travail se fait hors du gestionnaire (pas de ré-entrance)
                n = file.pop(0)
                if n == "SIGUSR1":
                    cnt["usr1"] += 1
                    ecrire("etat=actif")
                    evt("p3_usr1", n=cnt["usr1"])
                elif n == "SIGHUP":
                    cnt["hup"] += 1
                    ecrire("etat=configuration_relue")
                    evt("p3_hup", n=cnt["hup"])
                else:
                    ecrire("etat=arret_propre")
                    evt("p3_term")
                    os._exit(0)
    elif mode == "tetu":
        # Processus têtu : intercepte SIGTERM, SIGINT, SIGHUP et refuse de s'arrêter.
        chemin = sys.argv[3]
        file = []
        for nom in ("SIGTERM", "SIGINT", "SIGHUP"):
            signal.signal(getattr(signal, nom), lambda s, f, n=nom: file.append(n))
        with open(chemin, "w") as fh:
            fh.write("pret\n")
        while True:
            time.sleep(0.2)
            while file:
                evt("p3_tetu_sig", sig=file.pop(0))
    elif mode == "famille":
        # Un parent qui ne fait jamais wait() : un fils zombie et un fils actif.
        chemin = sys.argv[3]
        z = os.fork()
        if z == 0:
            os._exit(0)
        a = os.fork()
        if a == 0:
            while True:
                time.sleep(1)
        with open(chemin, "w") as fh:
            fh.write("%d %d\n" % (z, a))
        while True:
            time.sleep(5)


def lancer(args, stdin=None, limite=None):
    def pre():
        if limite:
            hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            resource.setrlimit(resource.RLIMIT_NOFILE, (limite, hard))
    return subprocess.Popen(
        args, start_new_session=True, preexec_fn=pre, close_fds=True,
        stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def moniteur_actif(etat):
    pid = etat.get("moniteur")
    if not pid:
        return False
    cmd = lire_proc(pid, "cmdline") or ""
    return "_moniteur" in cmd and etat_proc(pid) is not None


def demarrer_moniteur(etat):
    if not moniteur_actif(etat):
        p = lancer([PY, SCRIPT, "_moniteur"])
        etat["moniteur"] = p.pid
        sauver(ETAT, etat)


def moniteur():
    """Observe l'état réel des processus, journalise, et rend le lab à la fin du temps."""
    vu, morts = {}, {}
    while True:
        e = charger(ETAT)
        if not e or e.get("fin"):
            return
        now = time.time()
        if now >= e["limite"]:
            terminer_lab(e, auto=True, tuer_moniteur=False)
            return
        c = e.get("cibles", {})
        if "calcul2" in c:
            pid, bpid = c["calcul2"]["pid"], c["calcul2"]["bash"]
            s, sb = etat_proc(pid), etat_proc(bpid)
            prev = vu.get("p2")
            if s == "T" and prev != "T":
                evt("p2_stop")
            elif prev == "T" and s in ("R", "S", "D"):
                evt("p2_cont")
            vu["p2"] = s
            for k, x in (("py", s), ("sh", sb)):
                if x is None and k not in morts:
                    morts[k] = now
            if len(morts) == 2 and not vu.get("p2_mort"):
                vu["p2_mort"] = True
                evt("p2_mort", delta=abs(morts["py"] - morts["sh"]))
        if "tetu" in c and etat_proc(c["tetu"]["pid"]) is None and not vu.get("tetu_mort"):
            vu["tetu_mort"] = True
            evt("p3_tetu_mort")
        if "famille" in c:
            f = c["famille"]
            z, a, p = f["zombie"], f["actif"], f["pid"]
            if lettre_etat(z) == "Z" and not vu.get("z_vu"):
                vu["z_vu"] = True
                evt("p4_zombie_vu")
            if vu.get("z_vu") and etat_proc(p) is None and not vu.get("p_mort"):
                vu["p_mort"] = now
                evt("p4_parent_mort")
            if vu.get("p_mort"):
                if lettre_etat(z) is None and not vu.get("z_rec"):
                    vu["z_rec"] = True
                    evt("p4_zombie_recolte")
                if now - vu["p_mort"] >= 1.5 and not vu.get("orph"):
                    vu["orph"] = True
                    if etat_proc(a):
                        evt("p4_orphelin_vivant", ppid=champ_stat(a, 1))
            ni = champ_stat(a, 16)
            if ni is not None and ni != vu.get("ni", 0):
                vu["ni"] = ni
                evt("p4_nice", ni=ni)
        time.sleep(0.3)


# ----------------------------------------------------- fin de lab, temps, rendu
def fichiers_temp(etat):
    return [etat.get(k) for k in ("svc", "tetu_f", "fam") if etat.get(k)]


def processus_du_lab(inclure_moniteur=True):
    """PID des processus lancés par CE script : jamais les autres python3."""
    pids = []
    for d in os.listdir("/proc"):
        if d.isdigit() and int(d) != os.getpid():
            cmd = (lire_proc(int(d), "cmdline") or "").replace("\0", " ")
            if SCRIPT in cmd and ("_cible" in cmd or (inclure_moniteur and "_moniteur" in cmd)):
                pids.append(int(d))
    return pids


def arreter_cibles(etat, tuer_moniteur=True):
    if not etat:
        return
    for c in etat.get("cibles", {}).values():
        for k in ("pid", "bash", "actif", "zombie"):
            if c.get(k):
                try:
                    os.killpg(c[k], 9)
                except OSError:
                    try:
                        os.kill(c[k], 9)
                    except OSError:
                        pass
    for pid in processus_du_lab(inclure_moniteur=tuer_moniteur):
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    if tuer_moniteur and etat.get("moniteur"):
        try:
            os.kill(etat["moniteur"], 9)
        except OSError:
            pass
    for chemin in fichiers_temp(etat):
        try:
            os.remove(chemin)
        except OSError:
            pass


def creer_archive(etat):
    import tarfile
    archive = os.path.expanduser("~/rendu_%s.tar.gz" % etat["id"])
    with tarfile.open(archive, "w:gz") as t:
        for nom in (".etat.json", ".journal.jsonl", ".reponses.json", ".synthese.txt", ".preuves"):
            chemin = os.path.join(BASE, nom)
            if os.path.exists(chemin):
                t.add(chemin, arcname=nom)
    return archive


def terminer_lab(etat, auto, tuer_moniteur):
    """Marque la fin, crée l'archive, arrête les processus du lab et supprime les fichiers temporaires."""
    if not etat.get("fin"):
        evt("fin", auto=auto)
        etat["fin"] = True
        sauver(ETAT, etat)
    archive = creer_archive(etat)
    arreter_cibles(etat, tuer_moniteur)
    return archive


def reste_sec(etat):
    return etat["limite"] - time.time()


def rappel(etat):
    print("Temps restant : %d min (rendu automatique à 1h45)." % max(0, int(reste_sec(etat) // 60)))


# ----------------------------------------------------------- commandes étudiant
def exiger_etat():
    etat = charger(ETAT)
    if not etat:
        sys.exit("Lab non initialisé : lancez d'abord  python3 lab_proc.py init \"Nom Prénom\" ID")
    return etat


def exiger_actif():
    etat = exiger_etat()
    if not etat.get("fin") and reste_sec(etat) <= 0:
        archive = terminer_lab(etat, auto=True, tuer_moniteur=True)
        sys.exit("Temps écoulé (1h45) : votre travail a été rendu automatiquement (%s) et l'environnement nettoyé." % archive)
    if etat.get("fin"):
        sys.exit("Le lab est terminé : le travail est rendu, plus aucune action n'est acceptée.")
    return etat


def cmd_init(a):
    force = "--force" in a
    a = [x for x in a if x != "--force"]
    if len(a) < 2:
        sys.exit('Usage : python3 lab_proc.py init "Nom Prénom" ID')
    nom, ident = a[0], a[1]
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,20}", ident):
        sys.exit("ID invalide (3 à 20 caractères : lettres, chiffres, _ ou -).")
    if os.path.exists(ETAT) and not force:
        sys.exit("Un lab est déjà en cours. Appelez l'enseignant (ou utilisez --force pour tout réinitialiser).")
    if os.path.exists(ETAT):
        arreter_cibles(charger(ETAT))
        # On ne supprime que les fichiers d'état : le dossier peut contenir lab_proc.py lui-même.
        for f in (ETAT, JOURNAL, REPONSES, SYNTHESE):
            try:
                os.remove(f)
            except OSError:
                pass
        shutil.rmtree(PREUVES, ignore_errors=True)
    os.makedirs(PREUVES, exist_ok=True)
    nonce = secrets.token_hex(4)
    seed = h(ident + ":" + nonce)
    tok = h("tok" + seed)[:10]
    tag = h("log" + seed)[:8]
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    soft = 300 + int(h("lim" + seed)[:4], 16) % 500
    if hard != resource.RLIM_INFINITY and soft > hard:
        soft = hard // 2
    hard_txt = "unlimited" if hard == resource.RLIM_INFINITY else str(hard)
    debut = time.time()
    etat = {
        "nom": nom, "id": ident, "nonce": nonce, "tok": tok, "tag": tag,
        "soft": soft, "debut": debut, "limite": debut + DUREE_MAX_MIN * 60,
        "n_usr1": 3 + int(h("n" + seed)[:4], 16) % 5,            # 3 à 7 signaux SIGUSR1
        "nice": 5 + somme_chiffres(ident) % 10,                   # 5 à 14
        "svc": "/tmp/svc_%s.etat" % tag, "tetu_f": "/tmp/svc_%s.tetu" % tag, "fam": "/tmp/fam_%s.pids" % tag,
        "cibles": {}, "vals": {}, "fin": False,
        "attendus": {
            "p1_token": h(norm("TOK_" + tok) + nonce),
            "p1_absente": h(norm("VAR_LOCALE") + nonce),
            "p1_soft": h(norm(soft) + nonce),
            "p1_hard": h(norm(hard_txt) + nonce),
        },
    }
    sauver(ETAT, etat)
    sauver(REPONSES, {})
    evt("init", id=ident)
    demarrer_moniteur(etat)
    print("Lab initialisé pour %s (%s). Journal d'activité démarré." % (nom, ident))
    print("Durée maximale : %d min. À la fin du temps, le travail est rendu automatiquement." % DUREE_MAX_MIN)
    print("Fin anticipée : python3 lab_proc.py terminer")
    print("Suite : python3 lab_proc.py demarrer 1   (puis 2, 3, 4 au fil des parties)")


def cmd_demarrer(a):
    etat = exiger_actif()
    if not a or a[0] not in ("1", "2", "3", "4"):
        sys.exit("Usage : python3 lab_proc.py demarrer N   (N = 1 à 4)")
    n, c = a[0], etat["cibles"]
    nonce, att, vals = etat["nonce"], etat["attendus"], etat["vals"]
    cles_parties = {"1": "env", "2": "calcul2", "3": "service", "4": "famille"}
    if cles_parties[n] in c:
        if etat_proc(c[cles_parties[n]]["pid"]) is None and n != "4":
            sys.exit("Partie %s déjà démarrée, mais ses processus sont arrêtés (kill ou pkill).\n"
                     "Pour recommencer de zéro : python3 lab_proc.py init \"Nom Prénom\" ID --force" % n)
        sys.exit("Partie %s déjà démarrée. Repérez ses processus avec : pgrep -af _cible" % n)
    extra = []
    if n == "1":
        script = ('read -r s; VAR_LOCALE="LOC_$s"; export VAR_EXPORTEE="TOK_$s"; %s %s _cible env; '
                  'r=$?; exit $r') % (shlex.quote(PY), shlex.quote(SCRIPT))
        p = lancer(["bash", "-c", script], stdin=True, limite=etat["soft"])
        p.stdin.write((etat["tok"] + "\n").encode())
        p.stdin.close()
        fils = enfants(p.pid)
        c["env"] = {"pid": fils, "bash": p.pid}
        att["p1_ppid"] = h(norm(p.pid) + nonce)
        vals["p1_pid"] = fils
    elif n == "2":
        script = '%s %s _cible calcul; r=$?; sleep 86400; exit $r' % (shlex.quote(PY), shlex.quote(SCRIPT))
        p = lancer(["bash", "-c", script])
        fils = enfants(p.pid)
        c["calcul2"] = {"pid": fils, "bash": p.pid}
        att["p2_pid"] = h(norm(fils) + nonce)
        att["p2_pgid"] = h(norm(p.pid) + nonce)
        vals["p2_pid"], vals["p2_pgid"] = fils, p.pid
    elif n == "3":
        for f in (etat["svc"], etat["tetu_f"]):
            try:
                os.remove(f)
            except OSError:
                pass
        ps = lancer([PY, SCRIPT, "_cible", "service", etat["svc"]])
        pt = lancer([PY, SCRIPT, "_cible", "tetu", etat["tetu_f"]])
        attendre_fichiers([etat["svc"], etat["tetu_f"]])
        cs = int(masque(ps.pid, "SigCgt") or "0", 16)
        ct = int(masque(pt.pid, "SigCgt") or "0", 16)
        c["service"] = {"pid": ps.pid}
        c["tetu"] = {"pid": pt.pid}
        att["p3_pid"] = h(norm(ps.pid) + nonce)
        att["p3_sigcgt"] = h(str(cs) + nonce)
        att["p3_sigcgt_tetu"] = h(str(ct) + nonce)
        vals["p3_pid"], vals["p3_cgt"] = ps.pid, format(cs, "x")
        extra = ["Fichier d'état du service : %s" % etat["svc"],
                 "Objectif signaux : faire atteindre %d à usr1 dans ce fichier (un signal à la fois)." % etat["n_usr1"]]
    else:
        p = lancer([PY, SCRIPT, "_cible", "famille", etat["fam"]])
        attendre_fichiers([etat["fam"]])
        try:
            with open(etat["fam"]) as fh:
                z, ac = [int(x) for x in fh.read().split()]
        except (OSError, ValueError):
            sys.exit("Échec du démarrage de la partie 4 : relancez  python3 lab_proc.py demarrer 4")
        c["famille"] = {"pid": p.pid, "zombie": z, "actif": ac}
        att["p4_zombie"] = h(norm(z) + nonce)
        att["p4_parent"] = h(norm(p.pid) + nonce)
        vals["p4_zombie"], vals["p4_parent"] = z, p.pid
        extra = ["Valeur de priorité (nice) à appliquer au fils actif : %d" % etat["nice"]]
    etat["cibles"], etat["attendus"], etat["vals"] = c, att, vals
    sauver(ETAT, etat)
    evt("demarrage", partie=n)
    demarrer_moniteur(etat)
    print("Partie %s démarrée. Repérez les processus avec :  pgrep -af _cible" % n)
    for l in extra:
        print(l)
    rappel(etat)


def normaliser(cle, val):
    if cle in HEX:
        v = val.strip().lower()
        if v.startswith("0x"):
            v = v[2:]
        return str(int(v, 16)) if re.fullmatch(r"[0-9a-f]{1,16}", v) else None
    return norm(val)


def cmd_reponse(a):
    etat = exiger_actif()
    if len(a) < 2:
        sys.exit("Usage : python3 lab_proc.py reponse CLE VALEUR")
    cle, val = a[0], " ".join(a[1:]).strip()
    reps = charger(REPONSES, {})
    cles = list(STATIQUES) + list(DYNAMIQUES)
    if cle not in cles:
        sys.exit("Clé inconnue. Clés valides : " + ", ".join(cles))
    if "<" in val or ">" in val:
        sys.exit("Remplacez les chevrons < > par la valeur réelle, sans les écrire "
                 "(exemple : reponse p1_soft 765). Aucun essai consommé.")
    r = reps.get(cle, {"essais": 0})
    if r["essais"] >= ESSAIS_MAX:
        sys.exit("Limite de %d essais atteinte pour %s." % (ESSAIS_MAX, cle))
    c = etat["cibles"]
    ok, detail = False, ""
    if cle in STATIQUES:
        if STATIQUES[cle] not in c:
            sys.exit("Démarrez d'abord la partie concernée.")
        nv = normaliser(cle, val)
        if nv is None:
            sys.exit("Valeur hexadécimale attendue, exemple : 0000000000004203. Aucun essai consommé.")
        ok = h(nv + etat["nonce"]) == etat["attendus"].get(cle)
    else:
        if DYNAMIQUES[cle] not in c:
            sys.exit("Démarrez d'abord la partie concernée.")
        live = None
        if not re.fullmatch(r"-?\d+", val):
            detail = "valeur non numérique"
        elif cle == "p3_compteur":
            try:
                with open(etat["svc"]) as fh:
                    m = re.search(r"usr1=(\d+)", fh.read())
                live = int(m.group(1)) if m else 0
            except OSError:
                live = 0
            ok = live >= 1 and int(val) == live
        elif cle == "p4_ppid_orphelin":
            f = c["famille"]
            if etat_proc(f["pid"]) is not None:
                sys.exit("Le processus parent est encore vivant : cette réponse se lit APRÈS sa mort. "
                         "Aucun essai consommé.")
            live = champ_stat(f["actif"], 1)
            ok = live is not None and int(val) == live
        else:  # p4_nice
            live = champ_stat(c["famille"]["actif"], 16)
            ok = live is not None and int(val) == live and live == etat["nice"]
        detail = detail or "live=%s" % live
    reps[cle] = {"essais": r["essais"] + 1, "valeur": val, "ok": ok, "t": time.time(), "detail": detail}
    sauver(REPONSES, reps)
    print("Réponse enregistrée pour %s (essai %d/%d). Elle sera évaluée à la fin du lab."
          % (cle, r["essais"] + 1, ESSAIS_MAX))
    rappel(etat)


def cmd_sonde(a):
    etat = exiger_actif()
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    evt("p1_sonde",
        env_ok=os.environ.get("VAR_ETUDIANT") == etat["id"],
        ulimit_ok=soft == 100 + somme_chiffres(etat["id"]))
    print("Sonde enregistrée.")


def cmd_synthese(a):
    etat = exiger_actif()
    if not a or not os.path.isfile(a[0]):
        sys.exit("Usage : python3 lab_proc.py synthese synthese.txt")
    n = len([e for e in lire_journal() if e["evt"] == "synthese"]) + 1
    os.makedirs(PREUVES, exist_ok=True)
    shutil.copyfile(a[0], SYNTHESE)
    shutil.copyfile(a[0], os.path.join(PREUVES, "synthese_%02d.txt" % n))  # historique des dépôts
    evt("synthese", n=n, taille=os.path.getsize(a[0]))
    print("Synthèse enregistrée (dépôt n°%d). Redéposez-la à la fin de CHAQUE partie." % n)
    rappel(etat)


def cmd_statut(a):
    etat = exiger_etat()
    j = lire_journal()
    reps = charger(REPONSES, {})
    oui = lambda b: "oui" if b else "non"
    print("Étudiant : %s (%s)" % (etat["nom"], etat["id"]))
    if etat.get("fin"):
        print("Lab TERMINÉ : travail rendu (~/rendu_%s.tar.gz)." % etat["id"])
    else:
        rappel(etat)
    print("Parties démarrées :", ", ".join(sorted(etat["cibles"])) or "aucune")
    print("Processus          :", ", ".join("%s=%s" % (k, "actif" if etat_proc(v["pid"]) else "arrêté")
                                          for k, v in sorted(etat["cibles"].items())) or "aucun")
    print("P1 sonde exécutée         :", oui(premier(j, "p1_sonde")))
    print("P2 gel / reprise / groupe :", oui(premier(j, "p2_stop")), "/", oui(premier(j, "p2_cont")),
          "/", oui(premier(j, "p2_mort")))
    if "service" in etat["cibles"]:
        print("P3 fichier d'état service :", etat["svc"], "(objectif usr1 = %d)" % etat["n_usr1"])
    print("P3 SIGHUP / SIGTERM service:", oui(premier(j, "p3_hup")), "/", oui(premier(j, "p3_term")))
    print("P3 têtu tué               :", oui(premier(j, "p3_tetu_mort")))
    if "famille" in etat["cibles"]:
        print("P4 priorité (nice) cible  :", etat["nice"])
    print("P4 parent tué / zombie récolté:", oui(premier(j, "p4_parent_mort")), "/", oui(premier(j, "p4_zombie_recolte")))
    print("Dépôts de synthèse        :", len([e for e in j if e["evt"] == "synthese"]))
    print("Réponses déposées         :", ", ".join("%s(%d)" % (k, v["essais"]) for k, v in sorted(reps.items())) or "aucune")


def cmd_terminer(a):
    """Fin anticipée : rend le travail, arrête les processus du lab, supprime les fichiers temporaires."""
    etat = exiger_etat()
    if not etat.get("fin") and "--oui" not in a:
        print("Terminer le lab : votre travail est rendu (archive), les processus du lab sont arrêtés,")
        print("les fichiers temporaires supprimés. Vous ne pourrez plus rien déposer.")
        print("Avez-vous déposé votre synthèse finale (avec la section « Conclusion ») ?")
        if input("Confirmer ? (o/N) ").strip().lower() not in ("o", "oui"):
            sys.exit("Annulé.")
    archive = terminer_lab(etat, auto=False, tuer_moniteur=True)
    time.sleep(0.3)
    print("Travail rendu : %s" % archive)
    print("Processus du lab arrêtés, fichiers temporaires supprimés (restants : %d)." % len(processus_du_lab()))
    print("Votre journal et vos réponses restent dans %s pour la notation." % BASE)


def cmd_nettoyer(a):
    """Supprime les restes du lab (processus, fichiers /tmp). --tout : aussi journal et réponses."""
    etat = charger(ETAT)
    oui, tout = "--oui" in a, "--tout" in a
    if not oui:
        print("Ce nettoyage arrête %d processus du lab et supprime ses fichiers temporaires." % len(processus_du_lab()))
        if input("Continuer ? (o/N) ").strip().lower() not in ("o", "oui"):
            sys.exit("Annulé.")
    arreter_cibles(etat)
    if tout:
        for f in (ETAT, JOURNAL, REPONSES, SYNTHESE):
            try:
                os.remove(f)
            except OSError:
                pass
        shutil.rmtree(PREUVES, ignore_errors=True)
    time.sleep(0.3)
    print("Processus restants :", len(processus_du_lab()))


# ---------------------------------------------------------- notation enseignant
CONCL = [
    ("arrêt propre (SIGTERM) puis forcé (SIGKILL)", [r"sigterm", r"sigkill|kill -9|-9"]),
    ("zombies et orphelins", [r"zombie|defunct", r"wait|parent|init"]),
    ("gel, groupe, priorité", [r"sigstop|sigcont", r"nice|priorit|pgid|groupe"]),
]

QUESTIONS = {
    1: ("P1 - héritage (export, EMFILE)",
        [r"export", r"execve|environnement|h[ée]rit", r"emfile|too many|[ée]chou|erreur|refus"], "p1_sonde"),
    2: ("P2 - état T, mémoire, PGID et Ctrl+C",
        [r"\bT\b|stopp|suspend", r"m[ée]moire", r"sigint|ctrl|groupe|pgid"], "p2_stop"),
    3: ("P3 - SigCgt, SIGTERM/SIGKILL, signaux non interceptables",
        [r"sigkill|kill -9|-9", r"sigterm|propre|graceful|nettoy", r"sigcgt|masque|intercept|handler|gestionnaire"],
        "p3_usr1"),
    4: ("P4 - zombie, parent, orphelin, nice",
        [r"zombie|defunct|\bZ\b", r"wait|parent|r[ée]colt|init|orphelin|adopt", r"nice|priorit|renice"],
        "p4_parent_mort"),
}


def sections_partie(texte):
    """Découpe synthese.txt en sections « Partie N » (titre en début de ligne)."""
    s = {}
    m = re.split(r"(?im)^[ \t#*]*partie\s*([1-4])\b", texte)
    for i in range(1, len(m) - 1, 2):
        corps = re.split(r"(?im)^[ \t#*]*(?:conclusion|bilan)\b", m[i + 1])[0]
        s[int(m[i])] = s.get(int(m[i]), "") + corps
    return s


def lire_depots(journal):
    """Tous les dépôts de synthèse : (numéro, date, texte), d'après .preuves/synthese_NN.txt."""
    res = []
    for e in journal:
        if e["evt"] == "synthese":
            p = os.path.join(PREUVES, "synthese_%02d.txt" % e["n"])
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as f:
                    res.append((e["n"], e["t"], f.read()))
    return res


def perso_ok(section, n, etat):
    """Le diagnostic doit citer au moins une valeur propre à la machine de l'étudiant."""
    v = etat.get("vals", {})
    cles = {1: ["p1_pid"], 2: ["p2_pid", "p2_pgid"], 3: ["p3_pid"], 4: ["p4_zombie", "p4_parent"]}[n]
    toks = [str(v[k]) for k in cles if v.get(k)]
    if n == 1:
        toks.append(str(etat["soft"]))
    if any(re.search(r"(?<!\d)%s(?!\d)" % re.escape(t), section) for t in toks):
        return True
    if n == 3 and v.get("p3_cgt"):
        return bool(re.search(r"(?<![0-9a-f])0*%s(?![0-9a-f])" % v["p3_cgt"], section.lower()))
    return False


def note_questions(etat, depots, journal):
    """1 point par partie : questions « À noter » traitées ET diagnostic personnel, d'après les dépôts."""
    lignes, premiers = [], set()
    for n, (nom, motifs, preuve) in QUESTIONS.items():
        trouve = None
        manque = "section « Partie %d » absente" % n
        for k, t, texte in depots:
            s = sections_partie(texte).get(n, "")
            if len(s.strip()) < 60:
                continue
            if not all(re.search(m, s, re.I) for m in motifs):
                manque = "notions manquantes"
                continue
            if not perso_ok(s, n, etat):
                manque = "aucune valeur de votre machine (PID, masque...) dans le diagnostic"
                continue
            trouve = (k, t)
            break
        if not trouve:
            lignes.append((nom, 0, 1, manque))
            continue
        premiers.add(trouve[0])
        d = "validé au dépôt n°%d/%d" % (trouve[0], len(depots))
        ev = premier(journal, preuve)
        if ev and trouve[1] < ev["t"]:
            d += " (AVANT l'action correspondante)"
        lignes.append((nom, 1, 1, d))
    return lignes, len(premiers)


def note_conclusion(depots):
    texte = depots[-1][2] if depots else ""
    parts = re.split(r"(?im)^[ \t#*]*(?:conclusion|bilan)\b", texte)
    concl = parts[-1] if len(parts) > 1 else ""
    if len(concl.strip()) < 150:
        return [(nom, 0, 1, "section « Conclusion » absente ou trop courte (<150 car.)") for nom, _ in CONCL]
    res = []
    for nom, motifs in CONCL:
        ok = all(re.search(m, concl, re.I) for m in motifs)
        res.append((nom, 1 if ok else 0, 1, "" if ok else "notions manquantes"))
    return res


def calculer(etat, journal, reps, depots):
    journal = jusqua_fin(journal)
    L = []

    def add(nom, obtenu, maxi, detail=""):
        L.append((nom, obtenu, maxi, detail))

    def rep(cle, pts, nom):
        r = reps.get(cle)
        add(nom, pts if r and r["ok"] else 0, pts,
            "non répondu" if not r else "essais=%d" % r["essais"])

    qlignes, nprog = note_questions(etat, depots, journal)
    # Partie 1
    for cle, nom in (("p1_token", "variable exportée (token)"), ("p1_absente", "variable absente"),
                     ("p1_soft", "limite souple"), ("p1_hard", "limite stricte"), ("p1_ppid", "PPID du processus Python")):
        rep(cle, 0.4, "P1 - " + nom)
    sondes = [e for e in journal if e["evt"] == "p1_sonde"]
    add("P1 - preuve : variable exportée héritée", 0.5 if any(e["env_ok"] for e in sondes) else 0, 0.5)
    add("P1 - preuve : limite héritée (ulimit)", 0.5 if any(e["ulimit_ok"] for e in sondes) else 0, 0.5)
    add("Synthèse " + qlignes[0][0], *qlignes[0][1:])
    # Partie 2
    rep("p2_pid", 1, "P2 - PID du processus Python")
    rep("p2_pgid", 1, "P2 - PGID du groupe")
    stop = premier(journal, "p2_stop")
    cont = premier(journal, "p2_cont", stop["t"]) if stop else None
    mort = premier(journal, "p2_mort", cont["t"]) if cont else None
    add("P2 - preuve : gel SIGSTOP", 0.5 if stop else 0, 0.5)
    add("P2 - preuve : reprise SIGCONT", 0.25 if cont else 0, 0.25)
    add("P2 - preuve : arrêt du groupe entier", 0.25 if mort and mort["delta"] < 1.0 else 0, 0.25)
    add("Synthèse " + qlignes[1][0], *qlignes[1][1:])
    # Partie 3
    rep("p3_pid", 0.5, "P3 - PID du service")
    rep("p3_sigcgt", 0.5, "P3 - masque SigCgt du service")
    rep("p3_sigcgt_tetu", 0.5, "P3 - masque SigCgt du processus têtu")
    rep("p3_compteur", 0.5, "P3 - compteur usr1 lu dans le fichier d'état")
    n = etat["n_usr1"]
    add("P3 - preuve : SIGUSR1 reçu %d fois" % n,
        0.25 if any(e["n"] == n for e in journal if e["evt"] == "p3_usr1") else 0, 0.25)
    add("P3 - preuve : SIGHUP reçu", 0.25 if premier(journal, "p3_hup") else 0, 0.25)
    add("P3 - preuve : SIGTERM -> arrêt propre", 0.25 if premier(journal, "p3_term") else 0, 0.25)
    tsig = premier(journal, "p3_tetu_sig", cond=lambda e: e["sig"] == "SIGTERM")
    tmort = premier(journal, "p3_tetu_mort", tsig["t"]) if tsig else None
    add("P3 - preuve : SIGTERM ignoré puis SIGKILL", 0.25 if tmort else 0, 0.25)
    add("Synthèse " + qlignes[2][0], *qlignes[2][1:])
    # Partie 4
    rep("p4_zombie", 0.5, "P4 - PID du zombie")
    rep("p4_parent", 0.5, "P4 - PID du parent")
    rep("p4_ppid_orphelin", 0.5, "P4 - nouveau PPID du fils orphelin")
    rep("p4_nice", 0.5, "P4 - valeur nice du fils actif")
    zvu = premier(journal, "p4_zombie_vu")
    pm = premier(journal, "p4_parent_mort", zvu["t"]) if zvu else None
    zr = premier(journal, "p4_zombie_recolte", pm["t"]) if pm else None
    ov = premier(journal, "p4_orphelin_vivant", pm["t"]) if pm else None
    add("P4 - preuve : parent tué, zombie récolté", 0.25 if zr else 0, 0.25)
    add("P4 - preuve : fils orphelin resté vivant (kill ciblé)", 0.25 if ov else 0, 0.25)
    nice = premier(journal, "p4_nice", cond=lambda e: e["ni"] == etat["nice"])
    add("P4 - preuve : renice à %d" % etat["nice"], 0.5 if nice else 0, 0.5)
    add("Synthèse " + qlignes[3][0], *qlignes[3][1:])
    # Synthèse finale
    for nom, o, m, d in note_conclusion(depots):
        add("Conclusion - " + nom, o, m, d)
    add("Démarche progressive (parties validées dans >= 3 dépôts distincts)", 1 if nprog >= 3 else 0, 1,
        "dépôts distincts=%d" % nprog)
    return L


def cmd_noter(a):
    etat = exiger_etat()
    mdp = os.environ.get("LAB_MDP") or getpass.getpass("Mot de passe enseignant : ")
    if h(mdp) != MDP_HASH:
        sys.exit("Mot de passe incorrect.")
    journal, reps = lire_journal(), charger(REPONSES, {})
    depots = lire_depots(journal)
    if not depots and os.path.isfile(SYNTHESE):  # archive ancienne sans .preuves
        with open(SYNTHESE, encoding="utf-8", errors="replace") as f:
            depots = [(1, 0.0, f.read())]
    L = calculer(etat, journal, reps, depots)
    total = round(sum(o for _, o, _, _ in L), 2)
    utile = jusqua_fin(journal)
    fin = premier(utile, "fin")
    derniere = fin["t"] if fin else max([e["t"] for e in journal] or [time.time()])
    duree = (derniere - etat["debut"]) / 60
    alertes = []
    if not chaine_valide():
        alertes.append("ALERTE : journal d'activité altéré (chaîne de hash rompue)")
    if duree < 20:
        alertes.append("Attention : lab réalisé en %.0f min seulement" % duree)
    if fin and fin.get("auto"):
        alertes.append("Info : rendu automatique (temps de 1h45 écoulé)")
    if not fin:
        alertes.append("Attention : lab non terminé proprement (pas d'événement de fin)")
    ndep = len([e for e in journal if e["evt"] == "synthese"])
    if ndep == 1:
        alertes.append("Synthèse déposée en une seule fois (pas de notes progressives)")
    for nom, o, m, d in L:
        if "AVANT" in d:
            alertes.append("Réponse rédigée avant l'action : " + nom)
    lignes = ["Étudiant : %s (%s)" % (etat["nom"], etat["id"]), "Durée : %.0f min" % duree, ""]
    for nom, o, m, d in L:
        lignes.append("%-62s %5.2f / %-4s %s" % (nom, o, m, d))
    lignes += ["", "Dépôts de synthèse : %d" % ndep, "NOTE FINALE (automatique) : %.2f / 20" % total] + alertes
    rapport = "\n".join(lignes)
    print(rapport)
    sortie = os.path.join(BASE, "note_%s" % etat["id"])
    with open(sortie + ".txt", "w", encoding="utf-8") as f:
        f.write(rapport + "\n")
    sauver(sortie + ".json", {"id": etat["id"], "nom": etat["nom"], "total": total, "duree_min": round(duree),
                               "alertes": alertes,
                               "detail": [{"critere": n, "obtenu": o, "max": m, "info": d} for n, o, m, d in L]})
    nouveau = not os.path.exists(os.path.join(BASE, "notes.csv"))
    with open(os.path.join(BASE, "notes.csv"), "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if nouveau:
            w.writerow(["id", "nom", "total_sur_20", "duree_min", "alertes"])
        w.writerow([etat["id"], etat["nom"], total, round(duree), "; ".join(alertes)])
    if not HORS_LIGNE:  # jamais de kill sur la machine de l'enseignant (PID d'un autre poste)
        arreter_cibles(etat)
    etat["fin"] = True
    sauver(ETAT, etat)
    print("\nRapport enregistré : %s.txt / .json et notes.csv dans %s" % (sortie, BASE))


def cmd_noter_tous(a):
    """Note toute une classe : DOSSIER contient les fichiers rendu_<ID>.tar.gz."""
    import tarfile
    import glob
    if not a or not os.path.isdir(a[0]):
        sys.exit("Usage : python3 lab_proc.py noter-tous DOSSIER")
    dossier = a[0]
    mdp = os.environ.get("LAB_MDP") or getpass.getpass("Mot de passe enseignant : ")
    if h(mdp) != MDP_HASH:
        sys.exit("Mot de passe incorrect.")
    autorises = {".etat.json", ".journal.jsonl", ".reponses.json", ".synthese.txt"}
    resultats = []
    for archive in sorted(glob.glob(os.path.join(dossier, "rendu_*.tar.gz"))):
        ident = os.path.basename(archive)[len("rendu_"):-len(".tar.gz")]
        if not re.fullmatch(r"[A-Za-z0-9_-]{3,20}", ident):
            print("Ignoré (nom invalide) :", archive)
            continue
        cible_d = os.path.join(dossier, ident)
        os.makedirs(cible_d, exist_ok=True)
        with tarfile.open(archive) as t:
            for m in t.getmembers():
                nom = m.name
                if not (nom in autorises or nom == ".preuves" or nom.startswith(".preuves/")) or not (m.isfile() or m.isdir()):
                    continue  # on n'extrait que les fichiers attendus
                if hasattr(tarfile, "data_filter"):
                    t.extract(m, cible_d, filter="data")
                else:
                    t.extract(m, cible_d)
        env = dict(os.environ, LAB_MDP=mdp, LAB_DIR=cible_d)
        subprocess.run([PY, SCRIPT, "noter"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = charger(os.path.join(cible_d, "note_%s.json" % ident))
        if res:
            resultats.append(res)
        else:
            print("Échec de notation :", ident)
    sortie = os.path.join(dossier, "classe.csv")
    with open(sortie, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "nom", "total_sur_20", "duree_min", "alertes"])
        for r in resultats:
            w.writerow([r["id"], r["nom"], r["total"], r["duree_min"], "; ".join(r["alertes"])])
    print("%-12s %-22s %7s" % ("ID", "Nom", "TOTAL"))
    for r in resultats:
        print("%-12s %-22s %7.2f  %s" % (r["id"], r["nom"][:22], r["total"],
                                         "(" + "; ".join(r["alertes"]) + ")" if r["alertes"] else ""))
    print("\n%d étudiant(s) noté(s). Tableau : %s" % (len(resultats), sortie))


MEMO = """\
MÉMO : pièges fréquents du lab (durée maximale 1h45, rendu automatique ensuite)
 1. Les chevrons < > des énoncés ne se tapent jamais : écrivez la valeur réelle (ulimit -n 101, pas <101).
 2. Lancez toujours les commandes depuis ~/lab_proc_avance (sinon : « can't open file lab_proc.py »).
 3. Le PID est la 1re colonne de ps ; PPID = père, PGID = groupe, STAT = état (R, S, T, Z).
 4. Partie 1 : prenez le PID du fils Python (ligne qui se termine par « _cible env »), pas celui du « bash -c ».
    Lisez le jeton dans /proc/<PID>/environ, jamais dans la sortie de ps.
 5. Partie 3 : envoyez les signaux UN PAR UN, avec une seconde d'écart, puis relisez le fichier d'état.
    Un signal reçu pendant le traitement du précédent peut être perdu. SIGKILL et SIGSTOP ne s'interceptent pas.
 6. Partie 4 : le zombie est la ligne <defunct> ; le parent est son PPID. Pour libérer le zombie, tuez le PARENT
    avec kill <PID> (surtout pas kill -9 -<PGID> : vous tueriez aussi le fils actif).
 7. Synthèse : à la fin de CHAQUE partie, ajoutez une section « Partie N » (titre en début de ligne) avec
    vos réponses aux questions « À noter » ET vos diagnostics (commandes, PID, masques de VOTRE machine),
    puis redéposez : python3 lab_proc.py synthese synthese.txt. Terminez par une section « Conclusion ».
 8. Ne lancez jamais  pkill python3 : vous arrêteriez le journal d'activité.
 9. Pour recommencer de zéro : python3 lab_proc.py init "Nom Prénom" ID --force  (le chrono repart).
10. Terminé avant 1h45 ? python3 lab_proc.py terminer  (rend le travail et nettoie l'environnement).
"""


def cmd_aide(a):
    print(MEMO)


# ------------------------------------------------------------------- principal
def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == "_cible":
        cible(a[0])
    elif cmd == "_moniteur":
        moniteur()
    elif cmd == "noter-tous":
        cmd_noter_tous(a)
    elif cmd == "aide":
        cmd_aide(a)
    elif cmd == "nettoyer":
        cmd_nettoyer(a)
    elif cmd in ("terminer", "rendre"):
        cmd_terminer(a)
    elif cmd == "hash-mdp":
        print(h(a[0]))
    elif cmd in ("init", "demarrer", "reponse", "sonde", "synthese", "statut", "noter"):
        globals()["cmd_" + cmd](a)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
